# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The runbook done prompt: a Stop hook that blocks a turn once when it opened a pull request naming
a runbook batch and ran no read_batch.py --done for it (owner instruction and owner decision "Stop,
block once", 2026-11-28).

The hook runs end to end through pwsh, as the installed shim runs it, with a Stop input on stdin and
a transcript written here. The helper's matching is also tested directly, on every platform."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "scripts" / "hooks" / "runbook-done-prompt.ps1"
HELPER = ROOT / "scripts" / "hooks" / "runbook_done_prompt.py"
INSTALLER = ROOT / "scripts" / "coord" / "install-coordination.ps1"
HOOK_REL = "scripts/hooks/runbook-done-prompt.ps1"
SESSION = "sess-1234abcd"
PR_URL = "https://github.com/MEFORORG/MessageFoundry/pull/3410"
TIMEOUT = 60

_SRC = INSTALLER.read_text(encoding="utf-8")
_m = re.search(r"\$BATCH_DONE_MARKER\s*=\s*\"([^\"]+)\"", _SRC)
assert _m, "the installer lost $BATCH_DONE_MARKER"
MARKER = _m.group(1)


def _need_pwsh() -> None:
    # Per test, not per module: the helper tests below run on every platform.
    if shutil.which("pwsh") is None or os.name != "nt":
        pytest.skip("the hook and the installer need pwsh on Windows")


def _helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("runbook_done_prompt_under_test", HELPER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "wt"
    r.mkdir()
    for args in (
        ["init", "-q"],
        ["config", "user.email", "t@example.invalid"],
        ["config", "user.name", "t"],
        ["config", "commit.gpgsign", "false"],
    ):
        subprocess.run(["git", "-C", str(r), *args], check=True, capture_output=True)
    (r / "f.txt").write_text("x", encoding="utf-8")
    subprocess.run(["git", "-C", str(r), "add", "f.txt"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(r), "commit", "-qm", "init"], check=True, capture_output=True)
    return r


# ------------------------------------------------------------------------- transcript builders


def prompt(text: str = "open the PR") -> dict[str, Any]:
    return {"type": "user", "message": {"role": "user", "content": text}}


def call(tid: str, command: str, cwd: Path, tool: str = "Bash") -> dict[str, Any]:
    return {
        "type": "assistant",
        "cwd": str(cwd),
        "message": {
            "content": [
                {"type": "tool_use", "id": tid, "name": tool, "input": {"command": command}}
            ]
        },
    }


def result(tid: str, stdout: str, is_error: bool = False) -> dict[str, Any]:
    return {
        "type": "user",
        "message": {
            "content": [
                {"type": "tool_result", "tool_use_id": tid, "content": stdout, "is_error": is_error}
            ]
        },
        "toolUseResult": {"stdout": stdout, "stderr": "", "interrupted": False},
    }


def created(repo: Path, cmd: str, tid: str = "t1", tool: str = "Bash") -> list[dict[str, Any]]:
    return [call(tid, cmd, repo, tool), result(tid, PR_URL + "\n")]


def write_transcript(tmp_path: Path, entries: list[dict[str, Any]]) -> Path:
    t = tmp_path / "transcript.jsonl"
    t.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    return t


def stop_input(repo: Path, transcript: Path, active: bool = False) -> str:
    return json.dumps(
        {
            "session_id": SESSION,
            "hook_event_name": "Stop",
            "stop_hook_active": active,
            "transcript_path": str(transcript),
            "cwd": str(repo),
        }
    )


def _env(tmp_path: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("CLAUDE_CODE_REMOTE", "CLAUDE_CODE_HOST_SCHEDULED_RUN")
    }
    env["CLAUDE_CODE_SESSION_ATTENDED"] = "1"
    env["MEFOR_RUNBOOK_PROMPT"] = "on"
    env["MEFOR_RUNBOOK_PYTHON"] = sys.executable
    env["MEFOR_RUNBOOK_READ_BATCH"] = r"C:\skills\batch\read_batch.py"
    env["MEFOR_RUNBOOK_DONE_STATE_DIR"] = str(tmp_path / "state")
    temp = tmp_path / "temp"
    temp.mkdir(exist_ok=True)
    env["TMP"] = env["TEMP"] = str(temp)
    return env


def run_hook(
    repo: Path, tmp_path: Path, stdin: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    _need_pwsh()
    return subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HOOK)],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=repo,
        env=env or _env(tmp_path),
        timeout=TIMEOUT,
        check=False,
    )


def stop(repo: Path, tmp_path: Path, entries: list[dict[str, Any]], **kw: Any) -> str:
    """Run one Stop over these entries; the block reason, or '' for no block."""
    env = kw.pop("env", None)
    proc = run_hook(
        repo, tmp_path, stop_input(repo, write_transcript(tmp_path, entries), **kw), env
    )
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout:
        return ""
    out = json.loads(proc.stdout)
    assert set(out) == {"decision", "reason"} and out["decision"] == "block", out
    reason: str = out["reason"]
    return reason


# ------------------------------------------------------------------------------- the hook


def test_a_turn_that_opened_a_batch_pr_without_done_blocks_once(repo: Path, tmp_path: Path) -> None:
    entries = [
        prompt(),
        *created(repo, 'gh pr create --title "Batch 20014: hooks (BACKLOG #5850)" --body x'),
    ]
    reason = stop(repo, tmp_path, entries)
    print(reason)
    sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--short=11", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert "--done 20014 " in reason
    assert '--state "PR OPEN"' in reason
    assert f'--note "engine PR 3410 ({sha}) open"' in reason
    assert '--row 5850="In engine PR 3410 (batch 20014)"' in reason
    assert " 'C:\\skills\\batch\\read_batch.py' --done 20014 " in reason, "bash single quotes"
    assert "--state MERGED" in reason and "PARTIAL" in reason
    # The second Stop of the same session, over the same turn, does not block again.
    assert stop(repo, tmp_path, entries) == ""


def test_the_same_turn_with_done_run_does_not_block(repo: Path, tmp_path: Path) -> None:
    done = (
        r"C:\py\python.exe C:\skills\batch\read_batch.py --done 20014 --holder h "
        '--state "PR OPEN" --note n'
    )
    entries = [
        prompt(),
        *created(repo, 'gh pr create --title "Batch 20014: hooks" --body x'),
        call("t2", done, repo),
        result("t2", "recorded"),
    ]
    assert stop(repo, tmp_path, entries) == ""


def test_a_done_that_failed_still_blocks(repo: Path, tmp_path: Path) -> None:
    entries = [
        prompt(),
        *created(repo, 'gh pr create --title "Batch 20014: hooks" --body x'),
        call("t2", "read_batch.py --done 20014 --state MERGED", repo),
        result("t2", "R6 refused", is_error=True),
    ]
    assert "--done 20014 " in stop(repo, tmp_path, entries)


@pytest.mark.parametrize(
    "entries_of",
    [
        lambda r: [prompt(), call("t1", "git status", r), result("t1", "clean")],
        # The PR was opened in an earlier turn: a prompt typed since starts a new one.
        lambda r: [prompt(), *created(r, 'gh pr create -t "Batch 20014"'), prompt("thanks")],
        # A create that failed.
        lambda r: [
            prompt(),
            call("t1", 'gh pr create -t "Batch 20014"', r),
            result("t1", "pull request create failed", is_error=True),
        ],
        # A PR with no batch and no claimed row.
        lambda r: [prompt(), *created(r, 'gh pr create -t "Fix a typo"')],
    ],
)
def test_a_turn_with_no_unrecorded_batch_pr_does_not_block(
    repo: Path, tmp_path: Path, entries_of: Any
) -> None:
    assert stop(repo, tmp_path, entries_of(repo)) == ""


def test_stop_hook_active_does_not_block(repo: Path, tmp_path: Path) -> None:
    entries = [prompt(), *created(repo, 'gh pr create -t "Batch 20014"')]
    assert stop(repo, tmp_path, entries, active=True) == ""


def test_an_unattended_session_is_not_blocked(repo: Path, tmp_path: Path) -> None:
    env = _env(tmp_path)
    env["CLAUDE_CODE_SESSION_ATTENDED"] = "0"
    entries = [prompt(), *created(repo, 'gh pr create -t "Batch 20014"')]
    assert stop(repo, tmp_path, entries, env=env) == ""


def test_the_off_switch_silences_it(repo: Path, tmp_path: Path) -> None:
    env = _env(tmp_path)
    env["MEFOR_RUNBOOK_PROMPT"] = " OFF "
    entries = [prompt(), *created(repo, 'gh pr create -t "Batch 20014"')]
    assert stop(repo, tmp_path, entries, env=env) == ""


def test_a_powershell_create_gets_a_powershell_command(repo: Path, tmp_path: Path) -> None:
    cmd = '# Open the batch\'s PR now\ngh pr new `\n  --title "Batch 7: y" `\n  --body x'
    reason = stop(repo, tmp_path, [prompt(), *created(repo, cmd, tool="PowerShell")])
    assert f"& '{sys.executable}' 'C:\\skills\\batch\\read_batch.py' --done 7 " in reason


def test_a_body_file_outside_the_worktree_is_not_read(repo: Path, tmp_path: Path) -> None:
    body = tmp_path / "elsewhere" / "body.md"
    body.parent.mkdir(parents=True)
    body.write_text("batch 20014\n", encoding="utf-8")
    entries = [prompt(), *created(repo, f'gh pr create --title "hooks" --body-file "{body}"')]
    assert stop(repo, tmp_path, entries) == ""
    inside = repo / "body.md"
    inside.write_text("batch 20014\n", encoding="utf-8")
    entries = [prompt(), *created(repo, 'gh pr create --title "hooks" --body-file body.md')]
    assert "--done 20014 " in stop(repo, tmp_path, entries)


@pytest.mark.parametrize(
    "stdin",
    [
        "",
        "not json at all, pr create",
        '[1, 2, 3, "/pulls"]',
        json.dumps({"hook_event_name": "Stop", "transcript_path": 5}),
        json.dumps({"hook_event_name": "Stop", "transcript_path": "C:/no/such/file.jsonl"}),
    ],
)
def test_the_hook_always_exits_0(repo: Path, tmp_path: Path, stdin: str) -> None:
    proc = run_hook(repo, tmp_path, stdin)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


def test_a_missing_interpreter_still_exits_0(repo: Path, tmp_path: Path) -> None:
    env = _env(tmp_path)
    env["MEFOR_RUNBOOK_PYTHON"] = str(tmp_path / "no" / "python.exe")
    env["PATH"] = str(tmp_path / "empty")
    t = write_transcript(tmp_path, [prompt(), *created(repo, 'gh pr create -t "batch 20014"')])
    proc = run_hook(repo, tmp_path, stop_input(repo, t), env)
    assert proc.returncode == 0
    assert proc.stdout == ""
    assert "no interpreter at" in proc.stderr, "the missing-interpreter branch did not run"


# ----------------------------------------------------------------------------- the helper


def _args(mod: ModuleType, repo: Path, tmp_path: Path, **kw: str) -> Any:
    base = {
        "worktree": str(repo),
        "python": "py.exe",
        "read_batch": "rb.py",
        "temp_dir": str(tmp_path),
        "claims_dir": "",
        "state_dir": str(tmp_path / "state"),
        "git": "",
    }
    base.update(kw)
    return mod.argparse.Namespace(**base)


def test_held_backlog_rows_with_no_batch_print_the_lookup_hint(repo: Path, tmp_path: Path) -> None:
    mod = _helper()
    claims = tmp_path / "claims"
    claims.mkdir()
    (claims / "5850.json").write_text(json.dumps({"worktree": str(repo)}), encoding="utf-8")
    (claims / "5851.json").write_text(json.dumps({"worktree": "D:/other"}), encoding="utf-8")
    t = write_transcript(
        tmp_path, [prompt(), *created(repo, 'gh pr create -t "Hooks (BACKLOG #5850, #5851)"')]
    )
    args = _args(mod, repo, tmp_path, claims_dir=str(claims))
    text = mod.run(args, stop_input(repo, t))
    print(text)
    assert text is not None
    assert "names no runbook batch" in text and "BACKLOG #5850," in text
    assert "#5851" not in text, "a row held by another worktree was named"
    assert "Rows tab" in text and "--done <NN>" in text
    assert mod.run(args, stop_input(repo, t)) is None, "the same PR blocked twice"


def test_the_helper_reads_batches_and_ignores_rows_after_a_colon() -> None:
    mod = _helper()
    assert mod.batches_in("Batches 20014 and 20015; batch #52, batch-mode") == [20014, 20015, 52]
    assert mod.batches_in("Batch 20014: x\nRows in this batch: #5850, #5851") == [20014]
    assert mod.batches_in("this batch\n\n1. #5850") == []
    assert mod.batches_in("Batches 118-120") == [118, 119, 120]
    assert mod.batches_in("batch 20014, 5850 and 5851") == [20014]
    assert mod.backlog_rows_in("BACKLOG #5973, #5936 and PR #3383") == [5973, 5936]


def test_flags_are_read_from_the_create_segment_only() -> None:
    mod = _helper()
    listing = "gh api repos/MEFORORG/MessageFoundry/pulls --jq 'length' ; rm -f tmp.txt"
    assert mod.find_create(listing) is None
    found = mod.find_create(
        "gh api -X GET repos/o/r/pulls/5 && gh api repos/o/r/pulls -f title='batch 20014' -f head=x"
    )
    assert found is not None and found[0] == "rest" and "pulls/5" not in found[1]
    seg = mod.find_create('curl -H "Accept: x" u && gh pr create -t t')
    assert seg is not None and mod.CLI_HEAD.search(seg[1]) is None
    found = mod.find_create(
        'git commit -m "docs: explain gh pr create" && git push && gh pr create -t "Batch 52"'
    )
    assert found is not None and "Batch 52" in found[1] and "commit" not in found[1]


def test_comments_aliases_and_paths() -> None:
    mod = _helper()
    assert mod.find_create("# Open the batch's PR now\ngh pr create -t 'Batch 52'") is not None
    assert mod.find_create("gh pr new -t 'Batch 52'") is not None
    assert mod.find_create('& "C:\\Program Files\\GitHub CLI\\gh.exe" pr create -t x') is not None
    assert mod.find_create("/usr/bin/gh pr create -t x") is not None
    assert mod.find_create("gh pr create \\\n  --title x", "bash") == (
        "cli",
        "gh pr create    --title x",
    )


def test_paths_are_single_quoted_in_both_shells() -> None:
    mod = _helper()
    pr = mod.Created("MEFORORG", "MessageFoundry", 1)
    py = r"C:\Tools\O'Neil\py\python.exe"
    ps = mod.done_command(py, r"C:\rb.py", "52", pr, None, [], "pwsh")
    assert ps.startswith(r"& 'C:\Tools\O''Neil\py\python.exe' 'C:\rb.py' --done 52 ")
    sh = mod.done_command(py, r"C:\rb.py", "52", pr, None, [], "bash")
    assert sh.startswith("'C:\\Tools\\O'\\''Neil\\py\\python.exe' 'C:\\rb.py' --done 52 ")


def test_several_batches_fill_in_no_rows_and_rest_creates_are_read() -> None:
    mod = _helper()
    pr = mod.Created("MEFORORG", "MessageFoundry", 1)
    text = mod.message(pr, [20014, 20015], [], [5850, 5851], None, "py", "rb.py")
    assert text is not None and "--row 5850" not in text and "--row <ROW>=" in text
    body = json.dumps(
        {
            "number": 9,
            "html_url": "https://github.com/MEFORORG/MessageFoundry/pull/9",
            "body": "Refuses when the claim file already exists.",
            "head": {"sha": "0123456789abcdef0123456789abcdef01234567"},
        }
    )
    created_pr = mod.created_pr("rest", "gh api -X POST repos/o/r/pulls", body)
    assert created_pr is not None and created_pr.number == 9
    assert mod.head_sha("rest", "gh api -X POST repos/o/r/pulls", None, body) == "0123456789a"


def test_body_files_and_the_primary_checkout(tmp_path: Path) -> None:
    mod = _helper()
    m = mod.API_BODY_FILE.search('gh api -X POST repos/o/r/pulls -F "body=@C:\\My Files\\b.md"')
    assert m is not None and next(g for g in m.groups() if g) == "C:\\My Files\\b.md"
    pad = tmp_path / "claude" / "h" / "sess-1" / "scratchpad"
    pad.mkdir(parents=True)
    (pad / "b.md").write_text("batch 20014", encoding="utf-8")
    body = str(pad / "b.md")
    wt = str(
        tmp_path / "wt"
    )  # a worktree the pad is NOT inside, so only the scratchpad rule reads it
    assert mod.allowed_body_file(body, None, wt, "sess-1", str(tmp_path)) is not None
    assert mod.allowed_body_file(body, None, wt, "other-session", str(tmp_path)) is None
    assert mod.allowed_body_file(body, None, None, "sess-1", str(tmp_path)) is None
    unc = r"\\host\share\b.md"
    assert mod.allowed_body_file(unc, None, str(tmp_path), "s", str(tmp_path)) is None
    own = tmp_path / "repo" / ".git" / "mefor-coord"
    assert mod.is_primary(own, str(tmp_path / "repo")) is True
    assert mod.is_primary(own, str(tmp_path / "repo-wt")) is False
    assert mod.is_primary(None, str(tmp_path / "repo-wt")) is True


def test_round_four_matcher_cases(repo: Path, tmp_path: Path) -> None:
    mod = _helper()
    nl = chr(10)
    heredoc = nl.join(
        [
            "cat > b.md <<'EOF'",
            "Batch 7: this doesn't break",
            "EOF",
            "gh pr create -t 'B 7' -F b.md",
        ]
    )
    assert mod.find_create(heredoc) is not None
    here = nl.join(["$b = @'", "it's batch 7", "'@", "gh pr create -t 'Batch 7' --body $b"])
    assert mod.find_create(here, "pwsh") is not None
    assert mod.find_create("$url = gh pr create --title 'Batch 7' --body x", "pwsh") is not None
    assert mod.find_create('url=$(gh pr create --title "Batch 7" --body x)') is not None
    assert mod.batches_in("batches 7, 8, and 9") == [7, 8, 9]
    assert mod.backlog_rows_in("BACKLOG #1, #2, and #3") == [1, 2, 3]
    pr = mod.created_pr(
        "cli", "gh pr create", "fatal: a branch named 'b' already exists" + nl + PR_URL
    )
    assert pr is not None and pr.number == 3410
    assert (
        mod.created_pr("cli", "gh pr create", "a pull request for branch x already exists") is None
    )


def _run(
    mod: ModuleType, repo: Path, tmp_path: Path, entries: list[dict[str, Any]], **kw: str
) -> Any:
    t = write_transcript(tmp_path, entries)
    return mod.run(_args(mod, repo, tmp_path, **kw), stop_input(repo, t))


def test_a_done_in_the_same_call_and_a_compaction_mid_turn(repo: Path, tmp_path: Path) -> None:
    mod = _helper()
    same = 'gh pr create -t "Batch 7: x" && python read_batch.py --done 7 --state "PR OPEN"'
    assert _run(mod, repo, tmp_path, [prompt(), *created(repo, same)]) is None
    compact = {"type": "user", "isCompactSummary": True, "message": {"content": "summary"}}
    entries = [prompt(), *created(repo, 'gh pr create -t "Batch 8"'), compact]
    assert "--done 8 " in _run(mod, repo, tmp_path, entries)


def test_rows_stay_empty_when_the_pr_names_several_batches(repo: Path, tmp_path: Path) -> None:
    mod = _helper()
    entries = [
        prompt(),
        *created(repo, 'gh pr create -t "Batches 7 and 8 (BACKLOG #70, #80)"'),
        call("t2", "read_batch.py --done 7", repo),
        result("t2", "ok"),
    ]
    text = _run(mod, repo, tmp_path, entries)
    assert "--done 8 " in text and "--done 7 " not in text and "--row 70=" not in text


def test_a_claims_fault_keeps_a_batch_block(repo: Path, tmp_path: Path) -> None:
    mod = _helper()
    entries = [
        prompt(),
        *created(repo, 'gh pr create -t "Batch 7: x"', tid="a"),
        *created(repo, 'gh pr create -t "Fix (BACKLOG #55)"', tid="b"),
    ]
    text = _run(mod, repo, tmp_path, entries, claims_dir=str(tmp_path / "no-such-claims"))
    assert text is not None and "--done 7 " in text


# ---------------------------------------------------------------------------- the installer row


def _install(settings: Path, *args: str) -> None:
    _need_pwsh()
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(INSTALLER)]
        + ["-SettingsPath", str(settings), *args],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _stop_rows(settings: Path) -> list[dict[str, Any]]:
    data = json.loads(settings.read_text(encoding="utf-8-sig"))
    groups: list[dict[str, Any]] = data["hooks"].get("Stop", [])
    return groups


def test_the_installer_row_exists_and_installs_idempotently(tmp_path: Path) -> None:
    settings = tmp_path / "settings.json"
    foreign = {"hooks": [{"type": "command", "command": "echo foreign-stop"}]}
    settings.write_text(json.dumps({"hooks": {"Stop": [foreign]}}), encoding="utf-8")
    _install(settings)
    first = settings.read_text(encoding="utf-8-sig")
    ours = [g for g in _stop_rows(settings) if MARKER in g["hooks"][0]["command"]]
    assert len(ours) == 1
    assert "matcher" not in ours[0]
    assert f"'{HOOK_REL}'" in ours[0]["hooks"][0]["command"]
    assert "systemMessage" in ours[0]["hooks"][0]["command"], "the notice shim, as Stop rows use"
    assert "async" not in ours[0]["hooks"][0]
    assert "PostToolUse" not in json.loads(first)["hooks"]
    _install(settings)
    assert settings.read_text(encoding="utf-8-sig") == first
    before = _stop_rows(settings)
    _install(settings, "-Script", "runbook-done-prompt", "-Uninstall")
    assert _stop_rows(settings) == [g for g in before if MARKER not in g["hooks"][0]["command"]]
    assert foreign in _stop_rows(settings)


def test_the_row_is_listed_in_the_header_table() -> None:
    line = next(x for x in _SRC.splitlines() if "-> scripts/hooks/runbook-done-prompt.ps1" in x)
    assert line.strip().startswith("Stop ")
