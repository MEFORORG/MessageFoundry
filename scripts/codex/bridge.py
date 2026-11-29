# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Codex transport for the current Claude Code repo hooks and scripts.

No hook policy is copied here. Read .claude/settings.json for every event.
Account-level Claude settings, credentials and permissions are not imported.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import functools
import json
import math
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Must equal $blockExit in invoke.ps1; a mismatch leaves a block at 2, which its caller's
# pwsh -Command reports as 1.
BLOCK_EXIT = 10
EVENTS = (
    "SessionStart",
    "SessionEnd",
    "PreToolUse",
    "PostToolUse",
    "PermissionRequest",
    "UserPromptSubmit",
    "PreCompact",
    "PostCompact",
    "Stop",
    "SubagentStart",
    "SubagentStop",
)
POINTER_MARKER = "<!-- codex-claude-skill-pointer -->"
# Codex kills the whole bridge at its own per-event timeout (.codex/config.toml), and the bridge runs
# an event's hooks one after another, so they all share that one budget. The margin leaves time for
# the launcher, the interpreter and the reply.
DEFAULT_OUTER_TIMEOUT = 90.0
GIT_REPOSITORY_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE")
OUTER_TIMEOUT_MARGIN = 10.0
KILL_DRAIN_TIMEOUT = 3.0
# A day: longer than any event's budget, and well inside what subprocess's clock accepts.
MAX_TIMEOUT = 86400.0


def user_skill_directory() -> Path:
    config_root = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(config_root) if config_root else Path.home() / ".claude") / "skills"


@functools.cache
def repo_skill_directories(root: Path) -> tuple[Path, ...]:
    """This checkout's skills, then the primary checkout's for a linked worktree.

    .gitignore keeps .claude/skills out of git but for e2e-smoke/SKILL.md, so a linked worktree holds
    almost none of its own. Cached, because sync_skills resolves every pointer through source_skill
    and each would ask git again.
    """
    own = (root / ".claude/skills",)
    top = root.resolve()
    query = ["rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir"]
    try:
        lines = subprocess.run(  # nosec B603 B607 - fixed git query, no shell
            ["git", "-C", str(root), *query],
            env={k: v for k, v in os.environ.items() if k not in GIT_REPOSITORY_VARIABLES},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=True,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError) as exc:
        # On stderr, so source-skill's stdout stays one path line. Silence would hide the primary
        # checkout's skills with no trace. Outside any repository this is expected.
        detail = str(exc)
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            detail += f": {exc.stderr.strip()}"
        message = f"git query failed, primary checkout's skills not searched: {detail}"
        print(f"Codex bridge: warning: {message}", file=sys.stderr)
        return own
    # Only for a checkout's own top level, never a directory nested in some other repository. A bare
    # repository has no primary checkout; its common dir is not named .git.
    if len(lines) != 2 or Path(lines[0]).resolve() != top:
        return own
    common = Path(lines[1])
    if common.name == ".git" and common.parent.resolve() != top:
        return (*own, common.parent / ".claude/skills")
    return own


def source_skill(root: Path, name: str, *, user_skills: Path | None = None) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("Skill name must be a single directory name")
    for directory in (*repo_skill_directories(root), user_skills or user_skill_directory()):
        source = directory / name / "SKILL.md"
        if source.is_file():
            return source
    raise FileNotFoundError(f"Claude skill source not found: {name}")


def sync_skills(
    root: Path, *, migrate_copies: bool = False, user_skills: Path | None = None
) -> list[str]:
    """Refresh discovery metadata; keep procedure text solely in the Claude source."""
    sources_by_name = {}
    if user_skills is not None:
        sources_by_name.update((path.parent.name, path) for path in user_skills.glob("*/SKILL.md"))
    # Later updates win, so the order runs from lowest precedence to highest.
    for directory in reversed(repo_skill_directories(root)):
        sources_by_name.update((path.parent.name, path) for path in directory.glob("*/SKILL.md"))
    sources = [sources_by_name[name] for name in sorted(sources_by_name)]
    if not sources:
        raise FileNotFoundError("No skill sources found under .claude/skills")
    messages = []
    for source in sources:
        body = source.read_text(encoding="utf-8-sig")
        match = re.match(r"\A---\s*\n.*?\n---(?:\s*\n|$)", body, re.DOTALL)
        if not match:
            raise ValueError(f"Missing skill frontmatter: {source}")
        target = root / ".agents/skills" / source.parent.name / "SKILL.md"
        if target.exists():
            old = target.read_text(encoding="utf-8-sig")
            if POINTER_MARKER not in old:
                if not migrate_copies:
                    messages.append(
                        f"Unrelated or old skill left alone: {target.relative_to(root)}"
                    )
                    continue
                backup = root / ".codex/migration-backup" / target.relative_to(root)
                backup.parent.mkdir(parents=True, exist_ok=True)
                if not backup.exists():
                    backup.write_bytes(target.read_bytes())
        # Never a markdown link into .claude/skills/: .gitignore keeps everything under .claude/
        # except settings.json and skills/e2e-smoke/SKILL.md out of git, so such a link dangles in
        # every other clone and fails tests/test_link_resolution.py. source_skill() applies the
        # repo-first precedence at run time.
        pointer = (
            match[0].rstrip()
            + "\n\n"
            + POINTER_MARKER
            + "\n\n"
            + f"Run `pwsh -NoProfile -File scripts/codex/invoke.ps1 source-skill {source.parent.name}` "
            "from the repo root, then read the returned file "
            "before doing this task. That file is authoritative; do not copy its procedure here.\n\n"
            "Resolve its linked resources relative to its source directory. "
            "Read [the Codex transport notes](../../../docs/CODEX.md) for host-specific differences. "
            "Use this Codex task's identity, never Claude's session files.\n"
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists() or target.read_text(encoding="utf-8-sig") != pointer:
            target.write_text(pointer, encoding="utf-8")
        source_label = source.relative_to(root) if source.is_relative_to(root) else source
        messages.append(f"Pointer: {target.relative_to(root)} -> {source_label}")
    for target in (root / ".agents/skills").glob("*/SKILL.md"):
        if POINTER_MARKER not in target.read_text(encoding="utf-8-sig"):
            continue
        # The invocation-time resolver decides. A repo-only refresh did not enumerate user-level
        # sources, so it falls back to the default user directory exactly as an invocation would.
        try:
            source_skill(root, target.parent.name, user_skills=user_skills)
        except (FileNotFoundError, ValueError):
            messages.append(
                f"MISSING SOURCE: {target.relative_to(root)}; remove or rename this pointer"
            )
    return messages


class HookBlocked(Exception):
    """A hook exited 2. reason is what it wrote to stderr, stripped, or empty if it wrote nothing."""

    def __init__(self, reason: str = "") -> None:
        super().__init__(reason or "Claude hook blocked this event")
        self.reason = reason


def _seconds(value: object) -> float | None:
    """A timeout as positive, finite seconds, or None. A bool is not one, and neither is an int too
    large for a float, which JSON and TOML both allow."""
    if not isinstance(value, int | float) or isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except OverflowError:
        return None
    if not math.isfinite(seconds) or seconds <= 0:
        return None
    # Clamped, because subprocess rejects a timeout far below float max (1e300 overflows its clock).
    return min(seconds, MAX_TIMEOUT)


def outer_timeout(root: Path, event: str) -> float:
    """The timeout .codex/config.toml gives the bridge's own entry for this event, or the default."""
    try:
        config = tomllib.loads((root / ".codex/config.toml").read_text(encoding="utf-8-sig"))
        timeouts = [
            hook["timeout"]
            for group in config.get("hooks", {}).get(event, [])
            for hook in group.get("hooks", [])
            if "scripts/codex/invoke.ps1" in str(hook.get("command", "")) and "timeout" in hook
        ]
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError, TypeError) as exc:
        # The bridge never needed this file before; an unreadable or wrongly shaped one must not
        # fail every event.
        print(
            f"Codex bridge: .codex/config.toml unreadable, using the default: {exc}",
            file=sys.stderr,
        )
        return DEFAULT_OUTER_TIMEOUT
    # A cap that is not a positive finite number is no budget Codex could keep.
    usable = [seconds for value in timeouts if (seconds := _seconds(value)) is not None]
    if len(usable) != len(timeouts):
        print(
            f"Codex bridge: .codex/config.toml gives the bridge's {event} entry a timeout that is "
            "not a positive finite number; that entry is ignored",
            file=sys.stderr,
        )
    return min(usable, default=DEFAULT_OUTER_TIMEOUT)


def find_bash() -> str:
    """Claude Code runs a `shell: bash` hook under Git Bash on Windows; find that one, never WSL's."""
    found = shutil.which("bash")
    if os.name != "nt":
        if found:
            return found
        raise FileNotFoundError("bash not found for a shell: bash hook")
    candidates = []
    if configured := os.environ.get("CLAUDE_CODE_GIT_BASH_PATH"):
        candidates.append(Path(configured))
    if git := shutil.which("git"):
        # git.exe sits at several depths. bin/bash.exe first: it is the wrapper Git for Windows
        # launches, which puts /usr/bin on PATH. usr/bin/bash.exe started directly does not, so a
        # hook's own `bash` or coreutils could then resolve elsewhere, WSL's bash.exe included.
        # At most three levels up, which can pass the install root for a git.exe in cmd\ or bin\,
        # and never the drive root itself: that would try C:\bin, which any user may create.
        for parent in Path(git).resolve().parents[:3]:
            if parent.parent == parent:
                break
            candidates += [parent / "bin/bash.exe", parent / "usr/bin/bash.exe"]
    # System32's and WindowsApps' bash.exe launch WSL, which does not see this environment.
    if found and not re.search(r"[\\/](system32|windowsapps)[\\/]", found, re.IGNORECASE):
        candidates.append(Path(found))
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError(
        "Git Bash not found for a shell: bash hook; for a Git installed at a drive root and not "
        "on PATH, set CLAUDE_CODE_GIT_BASH_PATH"
    )


def hook_argv(root: Path, hook: dict) -> list[str]:
    command = hook["command"]
    if "args" in hook:
        return [
            command,
            *[str(arg).replace("${CLAUDE_PROJECT_DIR}", str(root)) for arg in hook["args"]],
        ]
    # A command-only source runs in the shell it names, as in Claude Code; with none, in the current
    # platform's shell. Environment expansion belongs to that shell.
    shell = hook.get("shell")
    if shell == "bash":
        return [find_bash(), "-c", command]
    if shell == "powershell" or (shell is None and os.name == "nt"):
        command = command.replace("${CLAUDE_PROJECT_DIR}", "$env:CLAUDE_PROJECT_DIR")
        return ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command]
    if shell is None:
        return ["sh", "-c", command]
    raise ValueError("Unsupported Claude hook shell: shell is not bash or powershell")


def run_hook(
    argv: list[str], payload: dict, root: Path, env: dict[str, str], timeout: float | None
) -> subprocess.CompletedProcess[str]:
    """subprocess.run, except a timeout never waits unbounded on the hook's descendants.

    On Windows subprocess.run kills only the direct child, then waits with no limit for any
    grandchild still holding the pipes, so a timeout kills the tree with taskkill /T. Whatever still
    holds the pipes after that gets a short drain, and is then abandoned to the bridge's own exit.
    """
    process = subprocess.Popen(  # nosec B603 - trusted repo hook; event data is stdin only
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=root,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    try:
        stdout, stderr = process.communicate(json.dumps(payload), timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            try:
                subprocess.run(  # nosec B603 B607 - fixed command, our own child's pid
                    ["taskkill", "/F", "/T", "/PID", str(process.pid)],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                # The direct child is still killed below, and the hook's own timeout, not this
                # error, still reaches the caller.
                print(f"Codex bridge: taskkill failed: {exc}", file=sys.stderr)
        process.kill()
        try:
            process.communicate(timeout=KILL_DRAIN_TIMEOUT)
        except subprocess.TimeoutExpired:
            print(
                "Codex bridge: a timed-out hook's descendant still holds its pipes", file=sys.stderr
            )
        raise
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def child_environment(root: Path, session_id: str) -> dict[str, str]:
    if not session_id:
        raise ValueError("Codex session id missing; pass --session-id or set CODEX_THREAD_ID")
    env = os.environ.copy()
    # These describe a Claude process/account. Never borrow a parent's identity.
    for name in tuple(env):
        if name.startswith("CLAUDE_") or name == "KORUS_SEAT":
            env.pop(name)
    env.update(
        KORUS_AGENT="codex",
        KORUS_SESSION_ID=session_id,
        KORUS_STATE_REL=".codex/sessions/"
        + base64.urlsafe_b64encode(session_id.encode()).decode().rstrip("="),
        CLAUDE_PROJECT_DIR=str(root),  # Path compatibility only, in this child process.
        PYTHONIOENCODING="utf-8",
    )
    return env


def merge_output(result: dict, update: dict) -> None:
    """Keep the strongest decision and all context across matching handlers."""
    for key in ("systemMessage", "stopReason", "reason"):
        if update.get(key):
            result[key] = "\n".join(filter(None, (result.get(key), update[key])))
    if update.get("continue") is False:
        result["continue"] = False
    if update.get("decision") == "block":
        result["decision"] = "block"
    if update.get("hookSpecificOutput"):
        target = result.setdefault("hookSpecificOutput", {})
        source = update["hookSpecificOutput"]
        for key, value in source.items():
            if key == "additionalContext":
                target[key] = "\n".join(filter(None, (target.get(key), value)))
            elif key not in ("permissionDecision", "permissionDecisionReason", "decision"):
                target[key] = value
        # An unrecognised or malformed decision is emitted as deny, ranked as one, so it fails closed:
        # Codex does not support ask for PreToolUse. An explicit null ranks as absent, as no decision.
        # A reason is carried only if it is usable, a non-blank str, on every event, so a null, blank
        # or non-text one is no reason and never replaces one. A recognised decision that ranks up
        # carries its own reason or none, never the weaker decision's. An unrecognised one stores
        # the bridge's unknown-decision reason, never its own text: it may have meant allow, so its
        # reason could tell the model a denied call was approved. A later recognised deny with a
        # usable reason replaces that stored reason on a tie. On a tie the earlier one is kept, and
        # so is its reason unless it had none or had the bridge's own and a later recognised deny
        # has a real one.
        decision = source.get("permissionDecision")
        reason = source.get("permissionDecisionReason")
        if _rank(decision, _PERMISSION_RANKS, unknown=3) > _rank(
            target.get("permissionDecision"), _PERMISSION_RANKS, unknown=3
        ):
            known = isinstance(decision, str) and decision in _PERMISSION_RANKS
            target["permissionDecision"] = decision if known else "deny"
            if not known:
                # Never the raw value, and never its own reason.
                target["permissionDecisionReason"] = _UNKNOWN_DECISION_REASON
            elif _usable_reason(reason):
                target["permissionDecisionReason"] = reason
            else:
                # Never the weaker decision's reason; a final deny then gets the fixed one.
                target.pop("permissionDecisionReason", None)
        elif (
            decision == "deny"
            and _usable_reason(reason)
            and target.get("permissionDecisionReason") in (None, _UNKNOWN_DECISION_REASON)
        ):
            # A real deny's reason tells the model what to do; none, or the bridge's own, does not.
            # Only a recognised deny: an unrecognised decision may have meant allow, so its reason
            # could tell the model the call was approved. merge_output only ever stores a usable
            # reason, so an unusable one in target is absent.
            target["permissionDecisionReason"] = reason
        # PermissionRequest's decision is an object whose behavior is allow or deny, ranked the same
        # way; a malformed one is passed on, having no neutral value. On a tie the later one wins
        # whole, as before ranking, so its updatedInput or interrupt is kept.
        if "decision" in source and _rank(_behavior(source["decision"]), _BEHAVIOR_RANKS) >= _rank(
            _behavior(target.get("decision")), _BEHAVIOR_RANKS
        ):
            target["decision"] = source["decision"]


_PERMISSION_RANKS = {"allow": 1, "ask": 2, "deny": 3}
_UNKNOWN_DECISION_REASON = "Codex bridge: a hook returned an unrecognised permissionDecision"
_BEHAVIOR_RANKS = {"allow": 1, "deny": 3}


def _usable_reason(reason: object) -> bool:
    """A reason worth carrying: non-blank text. A null, blank or non-text one is no reason."""
    return isinstance(reason, str) and bool(reason.strip())


def _rank(value: object, ranks: dict[str, int], unknown: int = 2) -> int:
    if value is None:
        return 0
    return ranks.get(value, unknown) if isinstance(value, str) else unknown


def _behavior(decision: object) -> object:
    """A decision's behavior; one that is set but is not an object with a behavior is malformed."""
    if decision is None:
        return None
    if isinstance(decision, dict) and decision.get("behavior") is not None:
        return decision["behavior"]
    return "malformed"


def _hook_label(hook: object, index: int) -> str:
    """The hook's command line for a fault message. A malformed entry is named by its position, never
    echoed, so a settings fragment does not land in the model's context."""
    try:
        return repr(" ".join(str(part) for part in (hook["command"], *hook.get("args", []))))  # type: ignore[index,attr-defined]
    except (KeyError, TypeError, AttributeError):
        return f"entry {index}"


def _check_update(update: dict, event: str) -> None:
    """Refuse output merge_output would fault on part-way, so a refused update merges nothing."""
    for key in ("systemMessage", "stopReason", "reason"):
        if update.get(key) and not isinstance(update[key], str):
            raise ValueError(f"Hook output {key} is not text")
    specific = update.get("hookSpecificOutput")
    if specific:
        if not isinstance(specific, dict):
            raise ValueError("Hook output hookSpecificOutput is not an object")
        if specific.get("additionalContext") and not isinstance(specific["additionalContext"], str):
            raise ValueError("Hook output additionalContext is not text")
        # merge_output drops a non-text one on every event, so none reaches Codex. On PreToolUse,
        # where the reason goes out with a deny, it is also a malformed output; elsewhere refusing a
        # stray one would fail the event and lose an earlier deny or block, or at SessionStart that
        # hook's context.
        reason = specific.get("permissionDecisionReason")
        if event == "PreToolUse" and reason is not None and not isinstance(reason, str):
            raise ValueError("Hook output permissionDecisionReason is not text")


def _merged(result: dict, update: dict) -> dict:
    """result with update merged in, refused whole if main could not serialise it.

    json.loads can parse nesting a little deeper than json.dumps can write, so output that parsed
    could still fail main's serialisation and lose every hook's context. The trial merge serialises
    only what main would print, so a deep value merge_output drops or replaces does not refuse the
    hook. The raw value is never echoed into the message.
    """
    trial = {**result}
    if "hookSpecificOutput" in trial:
        trial["hookSpecificOutput"] = {**trial["hookSpecificOutput"]}
    merge_output(trial, update)
    try:
        # allow_nan=False, as main prints: a bare NaN or Infinity token is not JSON Codex can read.
        json.dumps(trial, allow_nan=False)
    except RecursionError:
        raise ValueError("Hook output cannot be re-serialised: it is nested too deep") from None
    except ValueError:
        raise ValueError(
            "Hook output cannot be re-serialised: it holds a non-finite number"
        ) from None
    return trial


class _MalformedOutput(ValueError):
    """A hook's JSON output that is not an object: its output's fault, not its entry's."""


class _Phase:
    """Where dispatch is, so hook_output can name a fault's class without echoing its value."""

    kind = "payload"


#: A fault's class, by the phase dispatch was in and the exception it raised; the text after
#: "because" in the deny reason. Fixed, so no raw setting or output reaches the model.
_FAULT_REASONS = {
    "payload": "the hook payload is malformed",
    "settings": "the Claude hook settings are unreadable or malformed",
    "hook-settings": "a Claude hook entry is malformed",
    "timeout": "a Claude hook timed out",
    "hook-failed": "a Claude hook could not run or exited with an error",
    "output": "a Claude hook returned output the bridge cannot use",
    "internal": "the bridge hit an internal error",
}
_PHASE_FAULTS: dict[str, tuple[type[BaseException], ...]] = {
    "payload": (ValueError, KeyError, TypeError, AttributeError),
    "settings": (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        re.error,
    ),
    "output": (ValueError, KeyError, TypeError, AttributeError, RecursionError),
}


def _fault_reason(kind: str) -> str:
    return f"Codex bridge: this tool call is denied because {_FAULT_REASONS[kind]}."


def _fault_kind(phase: str, exc: BaseException) -> str:
    if phase == "hook":
        # A hook's own run: its timeout, its launch or exit, output nested too deep for json.loads,
        # and otherwise a fault in the entry itself, such as its type, timeout, shell or command.
        if isinstance(exc, subprocess.TimeoutExpired):
            return "timeout"
        if isinstance(exc, OSError | subprocess.SubprocessError):
            return "hook-failed"
        if isinstance(exc, RecursionError | _MalformedOutput):
            return "output"
        if isinstance(exc, ValueError | KeyError | TypeError | AttributeError | OverflowError):
            return "hook-settings"
        return "internal"
    expected = _PHASE_FAULTS.get(phase, ())
    return phase if isinstance(exc, expected) else "internal"


def _deny(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def hook_output(root: Path, payload: object) -> dict:
    """dispatch's output, except that a PreToolUse fault is a deny.

    Codex's hook documentation names exit 0 with a permissionDecision deny as the way to deny a tool
    call, and says an error can let the tool run, so a fault, which `__main__` would turn into a
    non-zero exit, must not reach it on PreToolUse. A hook's exit 2 is a block, not a fault, and
    is the same deny there too, since an outer `pwsh -Command` reports a bare exit 2 as 1; its
    reason is the hook's own stderr, or a fixed one. Every other event keeps its fault and exit 2
    behaviour; SessionStart reports and continues.
    """
    if not (isinstance(payload, dict) and payload.get("hook_event_name") == "PreToolUse"):
        return dispatch(root, payload)  # type: ignore[arg-type]
    phase = _Phase()
    try:
        return dispatch(root, payload, phase)
    except HookBlocked as exc:
        # The hook's stderr already went to stderr; the reason is only what the hook wrote as one.
        with contextlib.suppress(OSError, ValueError):
            print("Codex bridge: a PreToolUse hook exited 2, tool call denied", file=sys.stderr)
        return _deny(exc.reason or _BLOCK_REASON)
    # Broad on purpose, against CLAUDE.md section 6's catch-specifically default: on PreToolUse any
    # fault, a programming error included, must deny rather than let the tool run. It is logged.
    except Exception as exc:  # noqa: BLE001
        kind = _fault_kind(phase.kind, exc)
        deny = _deny(_fault_reason(kind))
        # On stderr only: the detail can name a setting, never the model-visible reason. A broken
        # stderr must not cost the deny.
        with contextlib.suppress(OSError, ValueError):
            print(
                f"Codex bridge: PreToolUse fault ({kind}), tool call denied: {exc}", file=sys.stderr
            )
        return deny


def dispatch(root: Path, payload: dict, phase: _Phase | None = None) -> dict:
    phase = phase or _Phase()
    phase.kind = "payload"
    event = payload["hook_event_name"]
    env = child_environment(root, payload.get("session_id", ""))
    phase.kind = "settings"
    config = json.loads((root / ".claude/settings.json").read_text(encoding="utf-8-sig"))
    if config.get("disableAllHooks"):
        return {}
    result: dict = {}
    deadline: float | None = None
    # Claude Code treats any SessionStart hook failure as non-blocking, so each SessionStart step below
    # that can fault on a malformed setting or output reports it and keeps every other hook's context.
    # Elsewhere a fault propagates. No hooks run at least when `disableAllHooks` above is truthy (any
    # truthy value, a string "false" included), when `hooks` is absent or an object without this
    # event's key, including `{}`, or when the event's value is an empty list; a group runs none when
    # its matcher does not match or its `hooks` is absent or empty. Outside SessionStart, at least
    # these raise: `hooks` present but not an object (null, false, 0, a list or a string included),
    # an event value present but not a list (null, false, 0, `{}` or a string included), a group
    # that is not an object, a bad matcher, and, in a group whose matcher matches, a `hooks`
    # present but not a list.
    # Raising alone does not stop the tool, since Codex reads the bridge's non-zero exit as
    # non-blocking; on PreToolUse, hook_output turns the raise into a deny, and that is what keeps a
    # null PreToolUse list from skipping every guard.
    hooks_config = config.get("hooks", {})
    hooks_fault = None
    if not isinstance(hooks_config, dict):
        if event != "SessionStart":
            raise TypeError("settings hooks is not an object")
        hooks_config, hooks_fault = {}, "hook settings are malformed: hooks is not an object"
    if event == "SessionStart":
        unknown = set(hooks_config) - set(EVENTS)
        context = (
            "Read CLAUDE.md now; it is the current repo authority. "
            "Read docs/CODEX.md for the Codex transport. "
            "Run identity-sensitive scripts through scripts/codex/invoke.ps1 run. "
            f"This Codex session id is {payload['session_id']}. "
            "Claude account usage and process-liveness tools do not measure Codex; "
            "use native Codex usage and task tools for those readings."
        )
        if unknown:
            context += " Unmapped Claude hook events need an adapter: " + ", ".join(sorted(unknown))
        merge_output(
            result, {"hookSpecificOutput": {"hookEventName": event, "additionalContext": context}}
        )
        if hooks_fault:
            _session_start_fault(result, hooks_fault)
    aliases = {str(payload.get("tool_name", ""))}
    if "Bash" in aliases:
        aliases.add("PowerShell")
    if "apply_patch" in aliases:
        aliases.update(("Edit", "Write"))
    discriminator = (
        aliases
        if event in ("PreToolUse", "PostToolUse", "PermissionRequest")
        else {
            str(
                payload.get(
                    "source",
                    payload.get("trigger", payload.get("agent_type", payload.get("reason", ""))),
                )
            )
        }
    )
    groups = hooks_config.get(event, [])
    if not isinstance(groups, list):
        if event != "SessionStart":
            raise TypeError(f"settings hooks.{event} is not a list")
        _session_start_fault(result, f"hook list is malformed: hooks.{event} is not a list")
        groups = []
    for group_index, group in enumerate(groups):
        phase.kind = "settings"
        try:
            matcher = group.get("matcher", "")
            if matcher not in ("", "*") and not any(
                re.search(matcher, value) for value in discriminator
            ):
                continue
            hooks = group.get("hooks", [])
            if not isinstance(hooks, list):
                raise TypeError(f"group {group_index}'s hooks is not a list")
        except (AttributeError, TypeError, re.error) as exc:
            if event != "SessionStart":
                raise
            _session_start_fault(result, f"hook group {group_index} is malformed: {exc}")
            continue
        for hook_index, hook in enumerate(hooks):
            phase.kind = "hook"
            try:
                if deadline is None:
                    # Read only once a hook will run, so an event with none skips the file. The
                    # margin never takes more than half the budget, or a short cap would run nothing.
                    cap = outer_timeout(root, event)
                    deadline = time.monotonic() + cap - min(OUTER_TIMEOUT_MARGIN, cap / 2)
                update = _hook_update(root, hook, payload, env, event, deadline)
                phase.kind = "output"
                if update is not None:
                    _check_update(update, event)
                    result = _merged(result, update)
            except _HOOK_FAULTS as exc:
                # A hook's exit 2 is a block, raised on every event but SessionStart. A fault is
                # raised too; on PreToolUse hook_output turns either into a deny, and elsewhere
                # `__main__` exits 2 with no output. docs/CODEX.md states what the registered line
                # returns.
                if event != "SessionStart":
                    raise
                _session_start_fault(result, f"hook {_hook_label(hook, hook_index)} failed: {exc}")
    phase.kind = "internal"
    return _final_pre_tool_use(result) if event == "PreToolUse" else result


#: The fields a PreToolUse deny keeps. Codex's hook documentation names these for PreToolUse; it
#: accepts updatedInput only with allow, and reports continue, stopReason and suppressOutput there,
#: or any field it does not support, as a failed hook run, and then runs the tool.
_DENY_FIELDS = frozenset(
    ("hookEventName", "permissionDecision", "permissionDecisionReason", "additionalContext")
)
_DENY_TOP_FIELDS = frozenset(("hookSpecificOutput", "systemMessage", "decision", "reason"))
_BLOCK_REASON = "Codex bridge: a hook blocked this tool call"
_DENY_REASON = "Codex bridge: a hook denied this tool call"


def _final_pre_tool_use(result: dict) -> dict:
    """A final deny with only the fields Codex reads for one, so no losing hook's field undoes it.

    A top-level block is a deny too, so a losing allow's permissionDecision or updatedInput does not
    go out beside it.
    """
    specific = result.get("hookSpecificOutput") or {}
    if result.get("decision") == "block" and specific.get("permissionDecision") != "deny":
        specific = {
            **specific,
            "permissionDecision": "deny",
            "permissionDecisionReason": result["reason"]
            if _usable_reason(result.get("reason"))
            else _BLOCK_REASON,
        }
    if specific.get("permissionDecision") != "deny":
        return result
    final = {key: value for key, value in result.items() if key in _DENY_TOP_FIELDS}
    reason = specific.get("permissionDecisionReason")
    final["hookSpecificOutput"] = {
        **{key: value for key, value in specific.items() if key in _DENY_FIELDS},
        # Merged from whichever hook wrote it last, so possibly absent or another event's name.
        "hookEventName": "PreToolUse",
        # A deny always carries a text reason; a hook may have given none, or a blank one.
        "permissionDecisionReason": reason if _usable_reason(reason) else _DENY_REASON,
    }
    return final


#: What one hook can raise from a malformed entry, its run or its output. RecursionError: output
#: nested too deep for json.loads. `__main__` catches the same set, but for HookBlocked.
_HOOK_FAULTS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    OverflowError,
    RecursionError,
    subprocess.SubprocessError,
    HookBlocked,
)


def _session_start_fault(result: dict, detail: str) -> None:
    message = f"Codex bridge: SessionStart {detail}"
    print(message, file=sys.stderr)
    merge_output(result, {"systemMessage": message})


def _hook_update(
    root: Path, hook: dict, payload: dict, env: dict[str, str], event: str, deadline: float
) -> dict | None:
    """Run one hook and return its output as an update for merge_output, or None for no output."""
    # A fault names the setting and the reason, never the raw value, which reaches systemMessage.
    if hook.get("type") != "command":
        raise ValueError("Unsupported Claude hook transport: type is not command")
    if hook.get("async"):
        raise ValueError("Unsupported Claude hook transport: async is set")
    # Checked before argv is resolved, so a bad setting is named ahead of any resolution fault.
    limit = hook.get("timeout", 30)
    seconds = None if limit is None else _seconds(limit)
    if limit is not None and seconds is None:
        raise ValueError("Claude hook timeout must be a positive finite number")
    argv = hook_argv(root, hook)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(argv, 0)
    completed = run_hook(
        argv, payload, root, env, remaining if seconds is None else min(seconds, remaining)
    )
    if completed.stderr:
        print(completed.stderr, file=sys.stderr, end="")
    if completed.returncode == 2:
        raise HookBlocked((completed.stderr or "").strip())
    completed.check_returncode()
    output = completed.stdout.strip()
    if not output:
        return None
    try:
        update = json.loads(output)
    except json.JSONDecodeError:
        if event != "SessionStart":
            print(output, file=sys.stderr)
            return None
        output = output.replace(
            "scripts\\coord\\seat.ps1",
            "scripts\\codex\\invoke.ps1 run scripts/coord/seat.ps1",
        )
        return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": output}}
    if not isinstance(update, dict):
        raise _MalformedOutput("Hook JSON output is not an object")
    return update


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=("hook", "run", "doctor", "sync-skills", "source-skill", "state-dir")
    )
    parser.add_argument("--session-id", default=os.environ.get("CODEX_THREAD_ID", ""))
    parser.add_argument("--migrate-copies", action="store_true")
    parser.add_argument("--include-user-skills", action="store_true")
    # A hook's exit 2 exits 2, or BLOCK_EXIT where argv is exactly `hook ... --block-exit 10`, the
    # form invoke.ps1 builds; it ends its process with 2 for it. It is taken out before argparse, so
    # no prefix of it is captured from a run script's own flags. Nothing inherits argv.
    argv = sys.argv[1:]
    block_exit = 2
    if argv[:1] == ["hook"] and argv[-2:] == ["--block-exit", str(BLOCK_EXIT)]:
        argv, block_exit = argv[:-2], BLOCK_EXIT
    args, rest = parser.parse_known_args(argv)
    if args.mode == "sync-skills":
        user_skills = user_skill_directory() if args.include_user_skills else None
        print(
            "\n".join(
                sync_skills(ROOT, migrate_copies=args.migrate_copies, user_skills=user_skills)
            )
        )
        return 0
    if args.mode == "source-skill":
        if len(rest) != 1:
            parser.error("source-skill requires exactly one skill name")
        print(source_skill(ROOT, rest[0]))
        return 0
    if args.mode == "state-dir":
        print(ROOT / child_environment(ROOT, args.session_id)["KORUS_STATE_REL"])
        return 0
    if args.mode == "hook":
        payload = json.load(sys.stdin)
        try:
            result = hook_output(ROOT, payload)
        except HookBlocked as exc:
            print(f"Codex bridge: {exc}", file=sys.stderr)
            return block_exit
        if result:
            print(json.dumps(result, allow_nan=False))
        return 0
    if args.mode == "doctor":
        config = json.loads((ROOT / ".claude/settings.json").read_text(encoding="utf-8-sig"))
        for event in config.get("hooks", {}):
            print(f"{event}: {'bridged' if event in EVENTS else 'UNMAPPED'}")
        for path in ("CLAUDE.md", ".pre-commit-config.yaml", "scripts/worktree/new.ps1"):
            if not (ROOT / path).is_file():
                raise FileNotFoundError(path)
            print(f"source: {path}")
        print(
            "Skills: .agents pointers read the current repo, the primary checkout of a linked "
            "worktree, and user-level Claude sources."
        )
        print("Hook activation still requires Codex project and hook trust.")
        return 0
    if not rest:
        parser.error("run requires a repo script and its arguments")
    script = (ROOT / rest[0]).resolve()
    if not script.is_relative_to(ROOT / "scripts") or not script.is_file():
        parser.error("run target must be an existing script under this repo's scripts/")
    if script.suffix not in (".ps1", ".py"):
        parser.error("run supports PowerShell and Python scripts")
    if script.name == "seat.ps1" and any(arg.lower() == "-bumpepoch" for arg in rest[1:]):
        parser.error("Claude's pool epoch does not apply to a Codex account")
    argv = (
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)]
        if script.suffix == ".ps1"
        else [sys.executable, str(script)]
    )
    return subprocess.call(  # nosec B603 - explicit user command, confined repo script, no shell
        [*argv, *rest[1:]], cwd=ROOT, env=child_environment(ROOT, args.session_id)
    )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
        RecursionError,
        re.error,
        subprocess.SubprocessError,
    ) as exc:
        print(f"Codex bridge: {exc}", file=sys.stderr)
        sys.exit(2)
