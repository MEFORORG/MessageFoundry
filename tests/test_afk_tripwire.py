# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""scripts/hooks/afk-tripwire.ps1: a Class C act in a shell command is recorded, not blocked
(ADR 0211; docs/AUTONOMY-PLAN.md section 4.4).

THE TWO ARMS ARE DISJOINT AND BOTH ARE REQUIRED. The hit arm alone passes for a hook that trips on
everything, and the pass arm alone for one that trips on nothing; the pass arm carries the quoted
mentions a commit message or a heredoc holds, because a tripwire that fires on prose is noise.

Every test drives the real hook as a subprocess with a real PreToolUse payload, from a sandbox git
repository (tests/_fake_gh.py), so a record lands in the sandbox's spool and a gh call would show.
"""

from __future__ import annotations

import itertools
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from tests._fake_gh import ROOT, Sandbox, make_sandbox

HOOK = ROOT / "scripts" / "hooks" / "afk-tripwire.ps1"
DISPATCHER = ROOT / "scripts" / "hooks" / "shell-guard-dispatch.ps1"

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not on PATH")


@pytest.fixture
def sb(tmp_path: Path) -> Sandbox:
    return make_sandbox(tmp_path)


def _payload(command: str, tool: str = "Bash") -> str:
    return json.dumps(
        {"tool_name": tool, "tool_input": {"command": command}, "session_id": "sess-trip-0001"}
    )


def _context(stdout: str) -> str | None:
    if not stdout.strip():
        return None
    out: dict[str, Any] = json.loads(stdout)
    assert "permissionDecision" not in out["hookSpecificOutput"], "the tripwire must not decide"
    context: str = out["hookSpecificOutput"]["additionalContext"]
    return context


def _run(sb: Sandbox, command: str, *, cloud: bool = True, tool: str = "Bash") -> str | None:
    extra = {"CLAUDE_CODE_REMOTE": "true"} if cloud else {}
    proc = sb.run(HOOK, stdin=_payload(command, tool), **extra)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    return _context(proc.stdout)


MUST_HIT = [
    pytest.param("git push --force origin b", "git push --force", id="push-force"),
    pytest.param("git push -f origin b", "git push --force", id="push-f"),
    pytest.param("git -C D:/x push -uf origin b", "git push --force", id="push-cluster"),
    pytest.param("git --super-prefix x/ push --force", "git push --force", id="super-prefix"),
    pytest.param(
        "cat <<'EOF' | git commit --no-verify -F -\nmsg\nEOF",
        "--no-verify",
        id="command-after-heredoc-opener",
    ),
    pytest.param(
        "cat <<EOF > f\nEOF\ngit push --force origin b", "git push --force", id="empty-heredoc"
    ),
    pytest.param(
        "git push origin $(git branch --show-current) --force",
        "git push --force",
        id="subexpression-argument",
    ),
    pytest.param("git push origin ${BR} --force", "git push --force", id="braced-variable"),
    pytest.param("git push \\\r\n--force origin b", "git push --force", id="crlf-continuation"),
    pytest.param("if ($a) { git push --force }", "git push --force", id="powershell-block"),
    pytest.param(
        "git -c core.hooksPath=/dev/null commit -m x", "core.hooksPath", id="hooks-path-override"
    ),
    pytest.param("SKIP=ruff,mypy git commit -m x", "SKIP=", id="pre-commit-skip"),
    pytest.param("$null = git push --force origin b", "git push --force", id="ps-assignment"),
    pytest.param("$r = git reset --hard", "git reset --hard", id="ps-assignment-reset"),
    pytest.param('git push "--force" origin b', "git push --force", id="quoted-flag"),
    pytest.param("git push --forc origin b", "git push --force", id="abbreviated-long"),
    pytest.param("git reset --ha", "git reset --hard", id="abbreviated-hard"),
    pytest.param(
        "gh variable set MEFOR_AFK_KILL --repo MEFORORG/MessageFoundry --body off",
        "kill switch",
        id="kill-switch-set",
    ),
    pytest.param(
        "gh api -X PATCH repos/MEFORORG/MessageFoundry/actions/variables/MEFOR_AFK_KILL"
        " -f value=off",
        "kill switch",
        id="kill-switch-patch",
    ),
    pytest.param("git push --force-with-lease origin b", "git push --force", id="lease"),
    pytest.param("git push origin +main:main", "git push --force", id="plus-refspec"),
    pytest.param("git push origin :old-branch", "git push ref deletion", id="colon-refspec"),
    pytest.param("git push origin --delete old", "git push ref deletion", id="delete"),
    pytest.param("git push -d origin old", "git push ref deletion", id="delete-short"),
    pytest.param("git commit --no-verify -m wip", "git commit --no-verify", id="no-verify"),
    pytest.param("git commit -nm wip", "git commit -n", id="commit-n-cluster"),
    pytest.param("git push --no-verify", "git push --no-verify", id="push-no-verify"),
    pytest.param("git reset --hard origin/main", "git reset --hard", id="reset-hard"),
    pytest.param("cd x && git reset --hard", "git reset --hard", id="after-separator"),
    pytest.param('bash -c "git reset --hard HEAD"', "git reset --hard", id="behind-bash-c"),
    pytest.param("pwsh -Command 'git push -f'", "git push --force", id="behind-pwsh-command"),
    pytest.param(
        r"pwsh -NoProfile -File scripts\worktree\remove.ps1 -Path x -Force",
        "remove.ps1 -Force",
        id="remove-force",
    ),
    pytest.param(r"& 'D:\a b\claim.ps1' -Release 5 -force", "claim.ps1 -Force", id="claim-force"),
    pytest.param(
        r"pwsh -File scripts\coord\alloc.ps1 -Kind adr -AllowOrphanedAllocations",
        "-AllowOrphanedAllocations",
        id="allow-orphaned",
    ),
    # BACKLOG #5587: an escaped quote closed the span, so the real close opened another and the act
    # after it read as quoted text.
    pytest.param(
        'echo "say \\"hi" ; git push --force origin b ; echo "end"',
        "git push --force",
        id="bash-escaped-double-quote",
    ),
    pytest.param(
        'pwsh -Command \'Write-Output "say `"hi" ; git push --force origin b\'',
        "git push --force",
        id="pwsh-command-backtick-escaped-quote",
    ),
    pytest.param(
        "echo $'it\\'s' ; git reset --hard ; echo 'x'",
        "git reset --hard",
        id="bash-ansi-c-escaped-quote",
    ),
    pytest.param("git push \\--force origin b", "git push --force", id="bash-escaped-flag"),
    # BACKLOG #5587, #8240 item 62: only a `$` that bash reads as one opens $'...'. Each command
    # opens with an escaped double quote, so the literal reading runs a span to the end and only
    # the bash reading can see the act.
    pytest.param(
        "echo \"a\\\"b\" \\$'x\\' ; git push --force origin b ; echo 'z'",
        "git push --force",
        id="bash-escaped-dollar-opens-no-ansi-c",
    ),
    pytest.param(
        "echo \"a\\\"b\" $$'x\\' ; git reset --hard ; echo 'z'",
        "git reset --hard",
        id="bash-pid-dollar-opens-no-ansi-c",
    ),
    pytest.param(
        "echo \"a\\\"b\" $\\\n'x\\' y\\' z' ; git push --force origin b",
        "git push --force",
        id="bash-joined-dollar-opens-ansi-c",
    ),
    pytest.param(
        "echo \"a\\\"b\" $\\\r\n'x\\' y\\' z' ; git push --force origin b",
        "git push --force",
        id="bash-crlf-joined-dollar-opens-ansi-c",
    ),
    pytest.param(
        "echo \"a\\\"b\" $$$\\\n'x\\' y\\' z' ; git push --force origin b",
        "git push --force",
        id="bash-third-dollar-opens-ansi-c",
    ),
    # The older rule, any `$` before the quote opens $'...', is still read, so an act only it sees
    # stays recorded (bash itself rejects these lines for their unclosed quotes). One per shape
    # where the two rules differ.
    pytest.param(
        "echo \"a\\\"b\" \\$'x\\' y' ; git push --force origin b",
        "git push --force",
        id="bash-older-dollar-rule-escaped-dollar",
    ),
    pytest.param(
        "echo \"a\\\"b\" $$'x\\' y' ; git push --force origin b",
        "git push --force",
        id="bash-older-dollar-rule-pid-dollar",
    ),
    pytest.param(
        "echo \"a\\\"b\" $\\\n'x\\' ; git push --force origin b ; echo '",
        "git push --force",
        id="bash-older-dollar-rule-joined-dollar",
    ),
    pytest.param(
        "echo \"a\\\"b\" $\\\n$'x\\' y' ; git push --force origin b",
        "git push --force",
        id="bash-older-dollar-rule-joined-pair",
    ),
]

MUST_PASS = [
    pytest.param("git status", id="status"),
    pytest.param("git push origin b", id="plain-push"),
    pytest.param("git push -u origin b", id="push-u"),
    pytest.param("git commit -am wip", id="commit-am"),
    pytest.param("git commit -m 'never use --no-verify or reset --hard'", id="quoted-message"),
    pytest.param('echo "git push --force"', id="echo-mention"),
    pytest.param("cat <<'EOF' > notes.txt\ngit push --force\nEOF\necho done", id="heredoc-body"),
    pytest.param(
        'git commit -F - <<"END-OF-MSG"\ngit reset --hard is never run here\nEND-OF-MSG',
        id="heredoc-dashed-delimiter",
    ),
    pytest.param("cat <<\\EOF\ngit push -f\nEOF", id="heredoc-escaped-delimiter"),
    pytest.param("git reset --soft HEAD~1", id="reset-soft"),
    pytest.param(r"pwsh -File scripts\worktree\remove.ps1 -Path x", id="remove-no-force"),
    pytest.param("Remove-Item -Force x.txt", id="remove-item-force"),
    pytest.param("git log --format=%H -n 3", id="log-n"),
    pytest.param("git push --progress origin b", id="push-progress"),
    pytest.param("git commit -uno -m x", id="commit-untracked-mode"),
    pytest.param("git push origin b # never --force", id="flag-in-comment"),
    pytest.param("git commit -m '--no-verify'", id="quoted-flag-as-message"),
    pytest.param(
        "gh api repos/MEFORORG/MessageFoundry/actions/variables/MEFOR_AFK_KILL",
        id="kill-switch-read",
    ),
    pytest.param("gh api repos/MEFORORG/MessageFoundry/pulls/1 -X PATCH -f x=y", id="other-gh"),
]

# BACKLOG #5587, per tool: the shell's own escapes are read, and only its own. Reading the other
# shell's would shift every later span in text that merely holds its escape character.
BY_TOOL = [
    pytest.param(
        "PowerShell",
        "Set-Location D:\\Code\\x\\\ngit push --force origin b",
        True,
        id="pwsh-trailing-backslash-is-no-continuation",
    ),
    pytest.param(
        "PowerShell",
        'Write-Output "say `"hi" ; git push --force origin b ; Write-Output "end"',
        True,
        id="pwsh-backtick-escaped-quote-hits",
    ),
    pytest.param(
        "PowerShell",
        '$root = "D:\\Code\\"\ngit -C $root commit -m "Explain the ban\ngit push --force is never used here"',
        False,
        id="pwsh-path-ending-in-backslash-is-no-escape",
    ),
    pytest.param(
        "Bash",
        'git commit -m "Fix `x`" -m "Body\ngit push --force is not used here"',
        False,
        id="bash-backtick-is-no-escape",
    ),
]


@pytest.mark.parametrize(("tool", "command", "hits"), BY_TOOL)
def test_each_tool_reads_its_own_shell_escapes(
    sb: Sandbox, tool: str, command: str, hits: bool
) -> None:
    context = _run(sb, command, tool=tool)
    assert (context is not None) is hits, (command, context)


@pytest.mark.parametrize(("command", "act"), MUST_HIT)
def test_each_class_c_act_trips(sb: Sandbox, command: str, act: str) -> None:
    context = _run(sb, command)
    assert context is not None, f"{command!r} did not trip"
    assert act in context and "Class C" in context


@pytest.mark.parametrize("command", MUST_PASS)
def test_ordinary_commands_and_mentions_do_not_trip(sb: Sandbox, command: str) -> None:
    assert _run(sb, command) is None


@pytest.mark.parametrize(
    ("command", "named"),
    [
        ("git push --force origin b", True),
        ("pwsh -NoProfile -File scripts/worktree/remove.ps1 -Path x -Force", True),
        ("git commit --no-verify -m x", False),
        ("git reset --hard", False),
    ],
)
def test_the_two_narrow_cases_are_named_only_on_a_hit_that_could_be_one(
    sb: Sandbox, command: str, named: bool
) -> None:
    """CLAUDE.md section 5 makes these two acts a session's own; any other hit stays plain Class C."""
    context = _run(sb, command)
    assert context is not None, f"{command!r} did not trip"
    assert ("Two narrow cases are yours" in context) is named, context
    if named:
        assert "kill switch reads off" in context, context


def test_powershell_tool_commands_trip_too(sb: Sandbox) -> None:
    assert _run(sb, "git reset --hard", tool="PowerShell") is not None


def test_a_hit_is_spooled_as_a_tripwire_record_with_no_network(sb: Sandbox) -> None:
    command = "git push --force https://user:SECRET-TOKEN@example.invalid/r.git b"
    context = _run(sb, command, cloud=False)
    assert context is not None and "Recorded as tripwire d" in context
    assert sb.calls == [], "the tripwire hook reached gh"
    (spooled,) = sb.spool()
    rec = json.loads(spooled.read_text(encoding="utf-8"))
    assert rec["kind"] == "tripwire" and rec["class"] == "C" and rec["outcome"] == "detected"
    assert rec["session"] == "sess-trip-0001"
    assert "git push --force" in rec["note"]
    assert "SECRET-TOKEN" not in spooled.read_text(encoding="utf-8"), "the command text was logged"


def test_a_hit_never_probes_an_unreachable_shared_root(sb: Sandbox) -> None:
    """The header says no network. A configured root that does not answer must not be probed:
    the probe would write coord-root-down.json, and a dead SMB read can hang for a minute."""
    proc = sb.run(HOOK, stdin=_payload("git reset --hard"), MEFOR_COORD_ROOT=r"\\192.0.2.1\coord")
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    context = _context(proc.stdout)
    assert context is not None and "Recorded as tripwire d" in context
    assert not (sb.coord / "coord-root-down.json").exists(), "the hook probed the shared root"
    assert len(sb.spool()) == 1
    assert "seat registry" not in proc.stderr, "decision.ps1's note escaped the hook's 2>$null"


def test_a_miss_writes_nothing(sb: Sandbox) -> None:
    assert _run(sb, "git status", cloud=False) is None
    assert sb.spool() == []


def test_a_cloud_session_is_told_but_writes_no_record(sb: Sandbox) -> None:
    context = _run(sb, "git reset --hard", cloud=True)
    assert context is not None and "your Manager logs it" in context
    assert not sb.coord.exists()


@pytest.mark.parametrize("raw", ["", "not json", '{"tool_input": {}}'])
def test_unreadable_payloads_fail_open_silently(sb: Sandbox, raw: str) -> None:
    proc = sb.run(HOOK, stdin=raw, CLAUDE_CODE_REMOTE="true")
    assert proc.returncode == 0 and proc.stdout == "", (proc.stdout, proc.stderr)


# ------------------------------------------------------------------ the two searches

# BACKLOG #5587: the first search makes only the readings the hook made at 2c5ee633840, which was
# main before the newer rule for where $'...' opens. The newer rule gets a search of its own, only
# when the first finds nothing and the command holds both `$` and `'`. "main" in a test name below
# is 2c5ee633840.

_SPLIT_ANCHOR = "    $segs = [System.Collections.Generic.List[object]]::new()\n"
_SPLIT_COUNTER = (
    "    [System.IO.File]::AppendAllText($env:TRIPWIRE_SPLIT_LOG,"
    ' $(if ($EveryDollar) { "older`n" } else { "newer`n" }))\n'
)


def _run_counting_splits(
    sb: Sandbox, command: str, tool: str = "Bash"
) -> tuple[str | None, list[str]]:
    """The hook's context, and one word per split call, in order: `older` for a call with the older
    $'...' rule (-EveryDollar), `newer` for one without it.

    Only the sandbox's own copy of the hook, in the test's temporary folder, is changed to log its
    calls. It runs as a cloud session, so it writes no decision record."""
    hook = sb.repo / HOOK.relative_to(ROOT)
    source = hook.read_text(encoding="utf-8")
    assert source.count(_SPLIT_ANCHOR) == 1, "the counter needs exactly one place to go"
    source = source.replace(_SPLIT_ANCHOR, _SPLIT_COUNTER + _SPLIT_ANCHOR)
    hook.write_text(source, encoding="utf-8", newline="\n")
    log = sb.repo / "split-calls.txt"
    proc = sb.run(
        HOOK,
        stdin=_payload(command, tool),
        CLAUDE_CODE_REMOTE="true",
        TRIPWIRE_SPLIT_LOG=str(log),
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    return _context(proc.stdout), log.read_text(encoding="utf-8").split()


def test_a_nested_act_main_records_needs_no_more_splits_than_mains_readings(sb: Sandbox) -> None:
    """Each reading can give a different `-c` body, so one more reading multiplies at every depth.
    Counted the same way on this command, the hook at 2c5ee633840 makes 14 split calls, and the one
    at d25f1abeec0, which read both $'...' rules together, makes 24. Hits are written only once all
    parsing ends, so extra calls can use up the hook's time limit and lose the record. It counts
    calls, not seconds, because a time depends on the machine."""
    context, calls = _run_counting_splits(
        sb, "bash -c bash -c git push o o o --force \\$'\\\\\\$\\'\\\\\\\\a'"
    )
    assert context is not None and "git push --force" in context
    assert len(calls) <= 14, calls


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("git push --force origin b ; echo \\$'x\\' y'", id="top-level"),
        pytest.param("bash -c \"git reset --hard\" ; echo \\$'x\\'", id="nested"),
    ],
)
def test_the_second_search_does_not_run_once_the_first_finds_an_act(
    sb: Sandbox, command: str
) -> None:
    """Each command holds both `$` and `'`, so only the first search's hit stops the second."""
    context, calls = _run_counting_splits(sb, command)
    assert context is not None, f"{command!r} did not trip"
    assert calls and set(calls) == {"older"}, calls


@pytest.mark.parametrize(
    ("tool", "command", "act"),
    [
        pytest.param(
            "Bash",
            "echo \"a\\\"b\" \\$'x\\' ; git push --force origin b ; echo 'z'",
            "git push --force",
            id="top-level",
        ),
        pytest.param(
            "Bash",
            "bash -c \"echo \\\\' \\\\\\$'x\\\\' ; git push --force origin b ; echo 'z'\"",
            "git push --force",
            id="nested-escaped-dollar",
        ),
        pytest.param(
            "Bash",
            "bash -c \"echo \\\\' \\$\\$'x\\\\' ; git reset --hard ; echo 'z'\"",
            "git reset --hard",
            id="nested-pid-dollar",
        ),
        pytest.param(
            "PowerShell",
            "bash -c \"echo \\' $$'x\\' ; git reset --hard ; echo 'z'\"",
            "git reset --hard",
            id="nested-under-powershell",
        ),
    ],
)
def test_the_second_search_runs_when_the_first_finds_nothing(
    sb: Sandbox, tool: str, command: str, act: str
) -> None:
    """Only the newer rule sees each act, so the hook at 2c5ee633840 records none of them."""
    context, calls = _run_counting_splits(sb, command, tool)
    assert context is not None and act in context, f"{command!r} did not trip"
    assert [rule for rule, _ in itertools.groupby(calls)] == ["older", "newer"], calls


def test_a_command_with_both_kinds_of_act_records_only_what_main_records(sb: Sandbox) -> None:
    """A KNOWN LIMIT, NOT FULL COVERAGE. Only the newer $'...' rule sees the second act here. The
    first search finds the first act, so the second search never runs, and the record and the
    reminder leave the second act out. That is exactly what the hook at 2c5ee633840 records for
    this command. The searches run in this order because hits are written only once all parsing
    ends: reading the newer rule as well could use up the hook's time limit and lose both acts."""
    context = _run(
        sb,
        "git reset --hard ; echo \"a\\\"b\" \\$'x\\' ; git push --force origin b ; echo 'z'",
    )
    assert context is not None and "this command carries git reset --hard. Under" in context


# ------------------------------------------------------------------ through the dispatcher


def _asker(tmp_path: Path) -> Path:
    guard = tmp_path / "ask-guard.ps1"
    guard.write_text(
        "$null = [Console]::In.ReadToEnd()\n"
        '[Console]::Out.Write(\'{"hookSpecificOutput":{"hookEventName":"PreToolUse",'
        '"permissionDecision":"ask","permissionDecisionReason":"because"}}' + "')\n",
        encoding="utf-8",
    )
    return guard


def _dispatch(sb: Sandbox, guards: list[Path], command: str) -> dict[str, Any]:
    local = [sb.repo / g.relative_to(ROOT) if g.is_relative_to(ROOT) else g for g in guards]
    proc = sb.run(DISPATCHER, *map(str, local), stdin=_payload(command), CLAUDE_CODE_REMOTE="true")
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    out: dict[str, Any] = json.loads(proc.stdout)
    return out


def test_the_dispatcher_passes_a_context_only_answer_through(sb: Sandbox) -> None:
    out = _dispatch(sb, [HOOK], "git reset --hard")
    assert "permissionDecision" not in out["hookSpecificOutput"]
    assert "AFK TRIPWIRE" in out["hookSpecificOutput"]["additionalContext"]


def test_the_dispatcher_joins_the_context_onto_a_kept_decision(sb: Sandbox, tmp_path: Path) -> None:
    out = _dispatch(sb, [_asker(tmp_path), HOOK], "git reset --hard")
    assert out["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert out["hookSpecificOutput"]["permissionDecisionReason"] == "because"
    assert "AFK TRIPWIRE" in out["hookSpecificOutput"]["additionalContext"]


def test_a_failed_guard_is_named_in_the_context_it_would_hide_behind(
    sb: Sandbox, tmp_path: Path
) -> None:
    """Writing a context exits 0, so a guard that failed open on the same call must be said."""
    out = _dispatch(sb, [tmp_path / "missing-guard.ps1", HOOK], "git reset --hard")
    assert "FAILED OPEN" in out["hookSpecificOutput"]["additionalContext"]
