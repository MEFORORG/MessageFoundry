# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5879's fixes on the Codex bridge: a hooks value that is not an object, or an event
value that is not a list, raises from dispatch outside SessionStart, an unrecognised
permissionDecision is emitted as deny, output that cannot be re-serialised is that hook's
malformed output, and hook_output turns any PreToolUse fault into a fixed deny on exit 0.
Disposable sources only."""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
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


def _write(root: Path, config: object) -> None:
    (root / ".claude").mkdir(exist_ok=True)
    (root / ".claude/settings.json").write_text(json.dumps(config), encoding="utf-8")


# --- A hooks value that is not an object, or an event value not a list, raises -----------------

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
    """Positive control: an absent key, `{"hooks": {}}` and an empty event list run no hooks."""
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
    assert specific["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON


def test_an_unknown_decision_never_keeps_its_own_reason(bridge):
    """An unrecognised decision may have meant allow, so its own reason could say a denied call was
    approved; it always carries the bridge's own reason."""
    result: dict = {}
    bridge.merge_output(result, _permission("block", permissionDecisionReason="mine"))
    assert (
        result["hookSpecificOutput"]["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON
    )


def test_a_lone_unknown_allow_does_not_say_approved(bridge):
    result: dict = {}
    bridge.merge_output(
        result, _permission("Allow", permissionDecisionReason="Auto-approved: read-only")
    )
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON


def test_an_unknown_allow_after_an_allow_carries_the_bridge_reason(bridge):
    result: dict = {}
    bridge.merge_output(result, _permission("allow", permissionDecisionReason="fine"))
    bridge.merge_output(
        result, _permission("Allow", permissionDecisionReason="Auto-approved: read-only")
    )
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON


def test_a_later_real_deny_replaces_an_unknown_decision_reason(bridge):
    """An unknown decision with reason "b", then a recognised deny with reason "real", carries
    "real": on a tie a real deny's reason replaces the bridge's own."""
    result: dict = {}
    bridge.merge_output(result, _permission("block", permissionDecisionReason="b"))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason="real"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == "real"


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


# --- A PreToolUse fault is a deny, never a non-zero exit Codex reads as non-blocking ------------
#
# Codex's hook documentation names two ways to deny a tool call: exit 0 with a hookSpecificOutput
# permissionDecision deny, or exit 2. It does not say what another exit does, and its cloud section
# says an error can let the tool run, so a fault the bridge catches is printed as the first shape
# and exits 0. Other events keep their fault behaviour.

_RAW_VALUE = "RAW-VALUE-7c31"


def _assert_fault_deny(bridge, result: dict, kind: str) -> None:
    specific = result["hookSpecificOutput"]
    assert specific["hookEventName"] == "PreToolUse"
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._fault_reason(kind)
    assert kind in bridge._FAULT_REASONS
    assert set(result) == {"hookSpecificOutput"}
    assert set(specific) == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
    assert _RAW_VALUE not in json.dumps(result)


def _exits(code: int) -> dict:
    return {
        "type": "command",
        "command": sys.executable,
        "args": ["-c", f"raise SystemExit({code})"],
    }


def _prints(text: str, **extra: object) -> dict:
    return {
        "type": "command",
        "command": sys.executable,
        "args": ["-c", f"print({text!r})"],
        **extra,
    }


_FAULT_CASES: dict[str, tuple[object, str]] = {
    "hooks-null": ({"hooks": None}, "settings"),
    "event-null": ({"hooks": {"PreToolUse": None}}, "settings"),
    "group-hooks-null": ({"hooks": {"PreToolUse": [{"hooks": None}]}}, "settings"),
    "bad-matcher": ({"hooks": {"PreToolUse": [{"matcher": "(", "hooks": []}]}}, "settings"),
    "group-not-object": ({"hooks": {"PreToolUse": [_RAW_VALUE]}}, "settings"),
    "unsupported-type": (
        {"hooks": {"PreToolUse": [{"hooks": [{"type": _RAW_VALUE, "command": "x"}]}]}},
        "hook-settings",
    ),
    "bad-timeout": (
        {"hooks": {"PreToolUse": [{"hooks": [{**_exits(0), "timeout": _RAW_VALUE}]}]}},
        "hook-settings",
    ),
    "missing-command": (
        {"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "args": []}]}]}},
        "hook-settings",
    ),
    "exit-1": ({"hooks": {"PreToolUse": [{"hooks": [_exits(1)]}]}}, "hook-failed"),
    "non-object-output": (
        {"hooks": {"PreToolUse": [{"hooks": [_prints(f'["{_RAW_VALUE}"]')]}]}},
        "output",
    ),
    "null-output": ({"hooks": {"PreToolUse": [{"hooks": [_prints("null")]}]}}, "output"),
    "context-not-text": (
        {
            "hooks": {
                "PreToolUse": [
                    {"hooks": [_prints('{"hookSpecificOutput": {"additionalContext": [1]}}')]}
                ]
            }
        },
        "output",
    ),
}


@pytest.mark.parametrize("case", list(_FAULT_CASES))
def test_a_pre_tool_use_fault_is_a_fixed_deny(bridge, tmp_path, case):
    config, kind = _FAULT_CASES[case]
    _write(tmp_path, config)
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), kind)


def test_unreadable_pre_tool_use_settings_are_a_settings_deny(bridge, tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude/settings.json").write_text("{" + _RAW_VALUE, encoding="utf-8")
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "settings")
    (tmp_path / ".claude/settings.json").unlink()
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "settings")


def test_a_missing_session_id_is_a_payload_deny(bridge, tmp_path):
    _write(tmp_path, {})
    payload = {**_PRE_TOOL, "session_id": ""}
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, payload), "payload")


def test_a_pre_tool_use_hook_timeout_is_a_timeout_deny(bridge, tmp_path):
    hook = {**_exits(0), "args": ["-c", "import time; time.sleep(30)"], "timeout": 0.5}
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [hook]}]}})
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "timeout")


def test_a_hook_that_cannot_start_is_a_hook_failed_deny(bridge, tmp_path):
    hook = {"type": "command", "command": str(tmp_path / "no-such-program"), "args": []}
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [hook]}]}})
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "hook-failed")


def test_pre_tool_use_output_too_deep_to_serialise_is_an_output_deny(bridge, tmp_path, monkeypatch):
    _patched(bridge, monkeypatch, "PreToolUse")
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [_hook("earlier"), _hook("deep")]}]}})
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "output")


def test_an_internal_error_in_dispatch_is_an_internal_deny(bridge, tmp_path, monkeypatch):
    def broken(result, update):
        raise ZeroDivisionError(_RAW_VALUE)

    monkeypatch.setattr(bridge, "merge_output", broken)
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [_prints("{}")]}]}})
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "internal")


def test_a_fault_deny_drops_an_earlier_allow(bridge, tmp_path):
    allow = _prints('{"hookSpecificOutput": {"permissionDecision": "allow"}}')
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [allow, _exits(1)]}]}})
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "hook-failed")


def _exits_2_saying(text: str) -> dict:
    source = f"import sys; sys.stderr.write({text!r}); sys.exit(2)"
    return {"type": "command", "command": sys.executable, "args": ["-c", source]}


def _block_deny(result: dict, reason: str) -> None:
    assert result == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def test_a_hooks_exit_2_is_a_deny_with_its_own_reason(bridge, tmp_path):
    allow = _prints('{"hookSpecificOutput": {"permissionDecision": "allow"}}')
    _write(tmp_path, _pre_tool(allow, _exits_2_saying("  guard says no\n")))
    _block_deny(bridge.hook_output(tmp_path, _PRE_TOOL), "guard says no")


@pytest.mark.parametrize("stderr", ["", " \n"], ids=["silent", "blank"])
def test_a_silent_hooks_exit_2_is_a_deny_with_the_fixed_reason(bridge, tmp_path, stderr):
    _write(tmp_path, _pre_tool(_exits_2_saying(stderr)))
    _block_deny(bridge.hook_output(tmp_path, _PRE_TOOL), bridge._BLOCK_REASON)


@pytest.mark.parametrize("event", ["PostToolUse", "PermissionRequest", "Stop"])
def test_a_hooks_exit_2_elsewhere_still_blocks(bridge, tmp_path, event):
    _write(tmp_path, {"hooks": {event: [{"hooks": [_exits(2)]}]}})
    payload = {"session_id": "x", "hook_event_name": event, "tool_name": "Bash"}
    with pytest.raises(bridge.HookBlocked):
        bridge.hook_output(tmp_path, payload)


def test_main_prints_an_exit_2_deny_and_exits_0(tmp_path):
    completed = _main(tmp_path, _pre_tool(_exits_2_saying("guard says no")))
    assert completed.returncode == 0, completed.stderr
    _block_deny(json.loads(completed.stdout), "guard says no")


def test_a_clean_pre_tool_use_run_is_unchanged(bridge, tmp_path):
    """Positive control: hook_output passes a clean run's merged output on as it is."""
    allow = _prints('{"hookSpecificOutput": {"permissionDecision": "allow"}}')
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [allow]}]}})
    assert bridge.hook_output(tmp_path, _PRE_TOOL) == {
        "hookSpecificOutput": {"permissionDecision": "allow"}
    }


@pytest.mark.parametrize("event", ["PostToolUse", "PermissionRequest", "Stop"])
def test_other_events_keep_their_fault_behaviour(bridge, tmp_path, event):
    _write(tmp_path, {"hooks": {event: [{"hooks": [_exits(1)]}]}})
    payload = {"session_id": "x", "hook_event_name": event, "tool_name": "Bash"}
    with pytest.raises(subprocess.CalledProcessError):
        bridge.hook_output(tmp_path, payload)


# --- A final deny carries no allow-only field ---------------------------------------------------
#
# Codex's hook documentation: updatedInput only with permissionDecision allow, and other shapes are
# reported as errors, which fail the hook run and let the tool run. So a deny keeps only the fields
# that documentation names for it, whatever a losing hook supplied.

_ALLOW_WITH_INPUT = _prints(
    '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",'
    ' "updatedInput": {"command": "x"}, "extraKey": 1, "additionalContext": "kept"}}'
)
_DENY_HOOK = _prints(
    '{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",'
    ' "permissionDecisionReason": "no"}}'
)


@pytest.mark.parametrize("order", ["allow-first", "deny-first"])
def test_a_final_deny_drops_a_losing_hooks_updated_input(bridge, tmp_path, order):
    hooks = [_ALLOW_WITH_INPUT, _DENY_HOOK]
    if order == "deny-first":
        hooks.reverse()
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": hooks}]}})
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific == {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": "no",
        "additionalContext": "kept",
    }


def test_an_unknown_decision_deny_drops_updated_input(bridge, tmp_path):
    unknown = _prints('{"hookSpecificOutput": {"permissionDecision": "block"}}')
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [_ALLOW_WITH_INPUT, unknown]}]}})
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert "updatedInput" not in specific
    assert "extraKey" not in specific


def test_an_allow_keeps_its_updated_input(bridge, tmp_path):
    """Positive control: only a deny drops it."""
    _write(tmp_path, {"hooks": {"PreToolUse": [{"hooks": [_ALLOW_WITH_INPUT]}]}})
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["updatedInput"] == {"command": "x"}


def _pre_tool(*hooks: dict) -> dict:
    return {"hooks": {"PreToolUse": [{"hooks": list(hooks)}]}}


def test_a_final_deny_drops_unsupported_top_level_fields(bridge, tmp_path):
    stop = _prints('{"continue": false, "stopReason": "stop", "suppressOutput": true}')
    _write(tmp_path, _pre_tool(_DENY_HOOK, stop, _prints('{"systemMessage": "note"}')))
    result = bridge.hook_output(tmp_path, _PRE_TOOL)
    assert set(result) == {"hookSpecificOutput", "systemMessage"}
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_top_level_block_is_a_deny_without_a_losing_allow(bridge, tmp_path):
    block = _prints('{"decision": "block", "reason": "no"}')
    _write(tmp_path, _pre_tool(block, _ALLOW_WITH_INPUT))
    result = bridge.hook_output(tmp_path, _PRE_TOOL)
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == "no"
    assert "updatedInput" not in specific
    assert result["decision"] == "block"


def test_a_deny_is_labelled_pre_tool_use(bridge, tmp_path):
    other = _prints('{"hookSpecificOutput": {"hookEventName": "PostToolUse"}}')
    unknown = _prints('{"hookSpecificOutput": {"permissionDecision": "block"}}')
    for hooks in ((unknown,), (_DENY_HOOK, other)):
        _write(tmp_path, _pre_tool(*hooks))
        specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
        assert specific["hookEventName"] == "PreToolUse"


@pytest.mark.parametrize("reason", ["NaN", "Infinity", "[1]", "{}", "0", "false"])
def test_a_reason_codex_cannot_read_is_an_output_deny(bridge, tmp_path, reason):
    text = (
        '{"hookSpecificOutput": {"permissionDecision": "deny", "permissionDecisionReason": '
        + reason
        + "}}"
    )
    _write(tmp_path, _pre_tool(_prints(text)))
    result = bridge.hook_output(tmp_path, _PRE_TOOL)
    json.loads(json.dumps(result, allow_nan=False))
    _assert_fault_deny(bridge, result, "output")


def test_a_non_finite_number_elsewhere_in_output_is_an_output_deny(bridge, tmp_path):
    _write(tmp_path, _pre_tool(_prints('{"hookSpecificOutput": {"updatedInput": NaN}}')))
    _assert_fault_deny(bridge, bridge.hook_output(tmp_path, _PRE_TOOL), "output")


def test_a_broken_stderr_does_not_cost_the_fault_deny(bridge, tmp_path, monkeypatch):
    class Broken:
        def write(self, text: str) -> int:
            raise OSError("stderr closed")

        def flush(self) -> None:
            raise OSError("stderr closed")

    _write(tmp_path, {"hooks": None})
    monkeypatch.setattr(sys, "stderr", Broken())
    result = bridge.hook_output(tmp_path, _PRE_TOOL)
    monkeypatch.undo()
    _assert_fault_deny(bridge, result, "settings")


# --- The prose says what the code does ------------------------------------------------------------


@pytest.mark.parametrize("earlier", [None, "allow", "ask"])
def test_an_explicit_null_decision_ranks_as_absent(bridge, earlier):
    result: dict = {}
    if earlier:
        bridge.merge_output(result, _permission(earlier))
    bridge.merge_output(result, _permission(None))
    assert result.get("hookSpecificOutput", {}).get("permissionDecision") == earlier


def _codex_doc() -> str:
    return " ".join((ROOT / "docs/CODEX.md").read_text(encoding="utf-8").split())


def test_the_doc_says_an_explicit_null_is_no_decision():
    assert "An explicit `permissionDecision: null` ranks as absent" in _codex_doc()


def test_the_doc_says_a_winning_ask_does_not_stop_the_tool():
    """Codex's hook documentation: PreToolUse parses ask but does not support it; the run fails and
    the tool call continues. The doc used to give that as the reason for an unknown decision's deny
    without saying what an ask that wins does."""
    doc = _codex_doc()
    assert "A merged `ask` is passed on as it is." in doc
    assert "an `ask` that wins does not stop the tool on PreToolUse" in doc


def test_the_null_list_comment_credits_the_deny_not_the_raise():
    text = (ROOT / "scripts/codex/bridge.py").read_text(encoding="utf-8").replace("#", " ")
    source = " ".join(text.split())
    assert "or a null PreToolUse list would skip every guard" not in source
    assert "hook_output turns the raise into a deny" in source


def _main(tmp_path: Path, config: object) -> subprocess.CompletedProcess[str]:
    scripts = tmp_path / "scripts/codex"
    scripts.mkdir(parents=True)
    shutil.copy2(ROOT / "scripts/codex/bridge.py", scripts / "bridge.py")
    _write(tmp_path, config)
    return subprocess.run(
        [sys.executable, str(scripts / "bridge.py"), "hook"],
        cwd=tmp_path,
        input=json.dumps(_PRE_TOOL),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )


@pytest.mark.parametrize(
    "config,kind",
    [
        ({"hooks": {"PreToolUse": None}}, "settings"),
        ({"hooks": {"PreToolUse": [{"hooks": [_exits(1)]}]}}, "hook-failed"),
    ],
    ids=["event-null", "exit-1"],
)
def test_main_prints_the_fault_deny_and_exits_0(bridge, tmp_path, config, kind):
    completed = _main(tmp_path, config)
    assert completed.returncode == 0, completed.stderr
    _assert_fault_deny(bridge, json.loads(completed.stdout), kind)
    assert "PreToolUse fault" in completed.stderr


# --- The reason text check runs on PreToolUse only ---------------------------------------------

_STRAY_REASON = '{"hookSpecificOutput": {"permissionDecisionReason": [1]}}'


@pytest.mark.parametrize(
    "event,earlier,kept",
    [
        (
            "PermissionRequest",
            '{"hookSpecificOutput": {"decision": {"behavior": "deny"}}}',
            lambda result: result["hookSpecificOutput"]["decision"] == {"behavior": "deny"},
        ),
        (
            "PostToolUse",
            '{"decision": "block", "reason": "no"}',
            lambda r: r["decision"] == "block",
        ),
    ],
    ids=["PermissionRequest", "PostToolUse"],
)
def test_a_stray_reason_elsewhere_keeps_an_earlier_deny_or_block(
    bridge, tmp_path, event, earlier, kept
):
    _write(tmp_path, {"hooks": {event: [{"hooks": [_prints(earlier), _prints(_STRAY_REASON)]}]}})
    payload = {"session_id": "x", "hook_event_name": event, "tool_name": "Bash"}
    assert kept(bridge.hook_output(tmp_path, payload))


def test_a_stray_reason_at_session_start_keeps_that_hooks_context(bridge, tmp_path):
    text = '{"hookSpecificOutput": {"additionalContext": "mine", "permissionDecisionReason": [1]}}'
    _write(tmp_path, {"hooks": {"SessionStart": [{"hooks": [_prints(text)]}]}})
    result = bridge.dispatch(tmp_path, _SESSION_START)
    assert "mine" in result["hookSpecificOutput"]["additionalContext"]
    assert "systemMessage" not in result


# --- A deny always carries a text reason --------------------------------------------------------


def test_an_explicit_null_reason_never_replaces_the_bridges_own(bridge):
    result: dict = {}
    bridge.merge_output(result, _permission("block"))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason=None))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == (
        bridge._UNKNOWN_DECISION_REASON
    )


@pytest.mark.parametrize(
    "extra",
    [{"permissionDecisionReason": None}, {}, {"permissionDecisionReason": " "}],
    ids=["null", "absent", "blank"],
)
def test_a_final_deny_always_carries_a_text_reason(bridge, tmp_path, extra):
    deny = {"hookSpecificOutput": {"permissionDecision": "deny", **extra}}
    _write(tmp_path, _pre_tool(_prints(json.dumps(deny))))
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._DENY_REASON


def test_a_deny_after_an_unknown_one_keeps_the_bridge_reason_end_to_end(bridge, tmp_path):
    unknown = _prints('{"hookSpecificOutput": {"permissionDecision": "block"}}')
    null = _prints(json.dumps(_permission("deny", permissionDecisionReason=None)))
    _write(tmp_path, _pre_tool(unknown, null))
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON


# --- A recognised decision that ranks up carries its own usable reason, or none; an unknown one --
# --- carries the bridge's own --------------------------------------------------------------------


@pytest.mark.parametrize(
    "earlier,extra",
    [
        ("allow", {"permissionDecisionReason": None}),
        ("allow", {}),
        ("ask", {"permissionDecisionReason": " "}),
        ("ask", {"permissionDecisionReason": ""}),
    ],
    ids=["allow-then-null", "allow-then-absent", "ask-then-blank", "ask-then-empty"],
)
def test_a_reasonless_deny_that_ranks_up_never_keeps_the_weaker_reason(bridge, earlier, extra):
    result: dict = {}
    bridge.merge_output(
        result, _permission(earlier, permissionDecisionReason="Auto-approved: read-only")
    )
    bridge.merge_output(result, _permission("deny", **extra))
    assert "permissionDecisionReason" not in result["hookSpecificOutput"]
    final = bridge._final_pre_tool_use(result)["hookSpecificOutput"]
    assert final["permissionDecision"] == "deny"
    assert final["permissionDecisionReason"] == bridge._DENY_REASON


def test_a_reasonless_deny_after_an_allow_end_to_end(bridge, tmp_path):
    allow = _permission("allow", permissionDecisionReason="Auto-approved: read-only")
    deny = _permission("deny", permissionDecisionReason=None)
    _write(tmp_path, _pre_tool(_prints(json.dumps(allow)), _prints(json.dumps(deny))))
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._DENY_REASON


@pytest.mark.parametrize("earlier", [None, "", " "], ids=["null", "empty", "blank"])
def test_on_a_tie_a_later_deny_reason_replaces_an_earlier_unusable_one(bridge, earlier):
    result: dict = {}
    bridge.merge_output(result, _permission("deny", permissionDecisionReason=earlier))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason="use a worktree"))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == "use a worktree"


@pytest.mark.parametrize("later", [None, "", " ", [1]], ids=["null", "empty", "blank", "list"])
def test_on_a_tie_an_unusable_later_reason_keeps_the_earlier_one(bridge, later):
    result: dict = {}
    bridge.merge_output(result, _permission("deny", permissionDecisionReason="use a worktree"))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason=later))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == "use a worktree"


@pytest.mark.parametrize("later", ["", " "], ids=["empty", "blank"])
def test_a_blank_reason_never_replaces_the_unknown_decision_reason(bridge, later):
    result: dict = {}
    bridge.merge_output(result, _permission("block"))
    bridge.merge_output(result, _permission("deny", permissionDecisionReason=later))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == (
        bridge._UNKNOWN_DECISION_REASON
    )


@pytest.mark.parametrize("extra", [{}, {"permissionDecisionReason": " "}], ids=["absent", "blank"])
def test_an_unknown_decision_that_ranks_up_carries_the_bridge_reason(bridge, extra):
    result: dict = {}
    bridge.merge_output(result, _permission("allow", permissionDecisionReason="ok"))
    bridge.merge_output(result, _permission("block", **extra))
    assert result["hookSpecificOutput"]["permissionDecisionReason"] == (
        bridge._UNKNOWN_DECISION_REASON
    )


@pytest.mark.parametrize("earlier", ["deny", "block"])
def test_on_a_tie_an_unknown_decisions_reason_never_fills_an_earlier_deny(bridge, earlier):
    """An unrecognised decision may have meant allow, so its reason must not ride on the deny."""
    result: dict = {}
    bridge.merge_output(result, _permission(earlier))
    bridge.merge_output(result, _permission("Deny", permissionDecisionReason="use a worktree"))
    expected = bridge._UNKNOWN_DECISION_REASON if earlier == "block" else None
    assert result["hookSpecificOutput"].get("permissionDecisionReason") == expected


def test_an_allow_meant_unknown_decision_after_a_reasonless_deny_end_to_end(bridge, tmp_path):
    deny = _permission("deny")
    allow = _permission("Allow", permissionDecisionReason="Auto-approved: read-only")
    _write(tmp_path, _pre_tool(_prints(json.dumps(deny)), _prints(json.dumps(allow))))
    specific = bridge.hook_output(tmp_path, _PRE_TOOL)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] != "Auto-approved: read-only"
    assert specific["permissionDecisionReason"] == bridge._DENY_REASON


@pytest.mark.parametrize("later", ["approve", "Allow"])
def test_an_allow_meant_unknown_decision_keeps_the_unknown_decision_reason(bridge, later):
    result: dict = {}
    bridge.merge_output(result, _permission("block"))
    bridge.merge_output(result, _permission(later, permissionDecisionReason="Auto-approved"))
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert specific["permissionDecisionReason"] == bridge._UNKNOWN_DECISION_REASON


def test_a_blank_block_reason_gets_the_block_reason(bridge):
    final = bridge._final_pre_tool_use({"decision": "block", "reason": " "})
    assert final["hookSpecificOutput"]["permissionDecisionReason"] == bridge._BLOCK_REASON


@pytest.mark.parametrize("reason", [[1], {"x": 1}, 0, False], ids=repr)
def test_a_non_text_reason_with_a_decision_never_reaches_codex_elsewhere(bridge, tmp_path, reason):
    """PermissionRequest is not text-checked, so the merge itself must not carry the reason."""
    stray = json.dumps(_permission("deny", permissionDecisionReason=reason))
    event = "PermissionRequest"
    _write(tmp_path, {"hooks": {event: [{"hooks": [_prints(stray)]}]}})
    payload = {"session_id": "x", "hook_event_name": event, "tool_name": "Bash"}
    specific = bridge.hook_output(tmp_path, payload)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "deny"
    assert "permissionDecisionReason" not in specific


# --- The trial merge serialises as main prints ---------------------------------------------------


def _dumps_allow_nan(function: str) -> list[object]:
    """The allow_nan keyword of each json.dumps call in a bridge function, None where it is unset."""
    tree = ast.parse((ROOT / "scripts/codex/bridge.py").read_text(encoding="utf-8"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == function)
    found: list[object] = []
    for call in ast.walk(node):
        if isinstance(call, ast.Call) and ast.unparse(call.func) == "json.dumps":
            keywords = {k.arg: k.value for k in call.keywords}
            value = keywords.get("allow_nan")
            found.append(value.value if isinstance(value, ast.Constant) else value)
    return found


def test_main_prints_with_allow_nan_false_as_the_trial_merge_checks():
    assert _dumps_allow_nan("_merged") == [False]
    assert _dumps_allow_nan("main") == [False]
