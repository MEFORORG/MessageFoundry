# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The daily-prune installer: the defaults that are load-bearing, and the guards that protect them.

``prune-merged.ps1`` shipped safe and nothing ever ran it. Measured 2026-09-18: 112 registered worktrees
against 5 live sessions, 38 GB under ``.claude/worktrees``. ``install-daily-prune.ps1`` schedules it, and
``run-daily-prune.ps1`` is what the schedule actually runs. Each property below fails silently, which is
why each one is pinned here rather than left to review.

**It must dry-run by default.** A scheduler that starts deleting worktrees the day it is installed gives
nobody a window to notice it is wrong about occupancy. Asserted in BOTH directions -- default lacks
``-Apply``, ``-Apply`` carries it -- because a test that only checks the default passes just as well
against a script that can never apply at all.

**It must agree with prune-merged.ps1 about which checkout is the primary.** ``prune-merged.ps1:236``
exits REFUSED when its ``-RepoRoot`` is not ``occupancy.ps1``'s ``PrimaryPath``. A scheduler that resolves
the primary its own way agrees by luck, and the day it stops agreeing the task logs REFUSED every night
forever with nothing pruned and nothing reporting that it is aimed wrong.

**It must not run as SYSTEM.** prune-merged's liveness fence reads each Claude config root's
``sessions/<pid>.json``. As SYSTEM those roots belong to a different profile, the fence reads nothing, and
a fence that cannot look vetoes nothing -- which silently converts the script's safest check into a no-op
while leaving every log line looking normal.

**What runs nightly must be a tracked file.** The task body was briefly a base64 ``-EncodedCommand`` built
from a here-string, so the only copy of the logging and exit-code logic lived inside a string: undiffable,
untestable, and unreadable from Task Scheduler without decoding a blob.

The ``CLAUDECODE`` guard is tested in paired arms: it must refuse under ``CLAUDECODE`` and must NOT refuse
without it. A guard that always throws is indistinguishable from one that works, and it is the one nobody
notices is broken.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import psutil
import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "scripts" / "worktree" / "install-daily-prune.ps1"
RUNNER = ROOT / "scripts" / "worktree" / "run-daily-prune.ps1"
PRUNE = ROOT / "scripts" / "worktree" / "prune-merged.ps1"
PROGRESS_WRITER = ROOT / "scripts" / "worktree" / "progress-writer.ps1"
FINISHED_HELPER = ROOT / "scripts" / "worktree" / "finished-worktree-removal.ps1"

# A decoy name so nothing here can touch the real task, and one constant so a rename cannot leave two
# tests pointing at differently-spelled tasks that both happen not to exist.
PROBE_TASK_NAME = "MEFOR-Worktree-Prune-TestProbe"

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None, reason="pwsh (PowerShell 7) not on PATH"
)

# Named once. Applied to the tests that reach past the installer's Windows-only check; deliberately NOT a
# module-level mark, because the CLAUDECODE guard fires BEFORE that check and must be provable on any OS.
requires_windows = pytest.mark.skipif(
    os.name != "nt", reason="reaches the installer's Windows-only scheduled-task path"
)


def run(*args: str, claudecode: bool = False) -> subprocess.CompletedProcess[str]:
    """Drive the real installer. ``-Json`` never registers anything, so this touches no task store."""
    env = {**os.environ}
    if claudecode:
        env["CLAUDECODE"] = "1"
    else:
        env.pop("CLAUDECODE", None)
    return subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(INSTALLER), *args],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )


def plan(*args: str) -> dict[str, Any]:
    proc = run("-Json", *args)
    assert proc.returncode == 0, f"-Json failed: {proc.stderr}"
    parsed: dict[str, Any] = json.loads(proc.stdout)
    return parsed


@requires_windows
def test_dry_run_is_the_default_and_apply_is_opt_in() -> None:
    """Both directions. Either assertion alone passes against a script that can only do one of them."""
    default = plan()
    applied = plan("-Apply")

    assert "-Apply" not in default["argument"], (
        "the installed task must NOT remove anything by default"
    )
    assert default["mode"] == "DRYRUN"

    assert "-Apply" in applied["argument"], "-Apply must reach the scheduled task's command line"
    assert applied["mode"] == "APPLY"


@requires_windows
def test_the_finished_claude_worktrees_step_is_opt_in_and_forwarded() -> None:
    """Both directions, and it must not imply -Apply: without it the runner only reports."""
    default = plan()
    opted = plan("-RemoveFinishedClaudeWorktrees")
    both = plan("-Apply", "-RemoveFinishedClaudeWorktrees")

    assert "-RemoveFinishedClaudeWorktrees" not in default["argument"]
    assert default["removeFinishedClaudeWorktrees"] is False

    assert "-RemoveFinishedClaudeWorktrees" in opted["argument"]
    assert opted["removeFinishedClaudeWorktrees"] is True
    assert "-Apply" not in opted["argument"], "the opt-in step must not arm removal by itself"
    assert opted["mode"] == "DRYRUN"

    assert "-RemoveFinishedClaudeWorktrees" in both["argument"]
    assert "-Apply" in both["argument"]
    assert both["mode"] == "APPLY"

    # The plan says whether the primary's runner declares the switch, read from the file itself;
    # registration refuses on a false, so this field must not lie.
    runner = Path(opted["runner"])
    declares = runner.is_file() and "RemoveFinishedClaudeWorktrees" in runner.read_text(
        encoding="utf-8"
    )
    field = opted["runnerDeclaresRemoveFinishedClaudeWorktrees"]
    assert field is (declares if runner.is_file() else None)


@requires_windows
def test_it_agrees_with_prune_merged_about_the_primary_checkout() -> None:
    """The installer's primary must be the one prune-merged.ps1 would accept, not merely a valid repo."""
    p = plan()
    repo_root = Path(p["repoRoot"])

    assert ".claude" not in repo_root.parts, f"resolved a worktree, not the primary: {repo_root}"
    assert "worktrees" not in repo_root.parts, f"resolved a worktree, not the primary: {repo_root}"
    assert (repo_root / ".git").exists(), f"not a checkout: {repo_root}"

    # The authority, asked directly: occupancy.ps1's PrimaryPath is the value prune-merged.ps1:236
    # compares against. Anything else here would be a second opinion.
    probe = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{ROOT / 'scripts' / 'coord' / 'occupancy.ps1'}'; "
            f"(Get-WorktreeOccupancy -Repo '{ROOT}').PrimaryPath",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    authority = probe.stdout.strip()
    assert authority, f"could not read PrimaryPath: {probe.stderr}"
    assert Path(authority) == repo_root, (
        f"installer says {repo_root}, occupancy.ps1 says {authority} -- "
        "prune-merged.ps1 would exit REFUSED every night"
    )


@requires_windows
def test_the_task_does_not_run_elevated_or_as_system() -> None:
    p = plan()
    assert p["runLevel"] == "Limited"
    assert p["logonType"] == "Interactive"
    assert "SYSTEM" not in p["userId"].upper(), "SYSTEM blinds prune-merged's liveness fence"


@requires_windows
def test_what_runs_nightly_is_a_tracked_file_not_manufactured_text() -> None:
    """Pins the fix for the base64 here-string: the task body must be a file on disk."""
    p = plan()

    assert "EncodedCommand" not in p["argument"], (
        "the task body must not be manufactured text -- it cannot be diffed, tested or read back"
    )
    runner = Path(p["runner"])
    assert f'-File "{runner}"' in p["argument"]
    assert runner.name == RUNNER.name
    assert runner.suffix == ".ps1"
    # Not `runner.is_file()`: run from a worktree before this change lands, the primary legitimately does
    # not have it yet. What must hold either way is that the plan does not LIE about which it is -- the
    # installer refuses to register on a false here, and that refusal is only as good as this field.
    assert p["runnerExists"] is runner.is_file()


@requires_windows
def test_the_scheduled_runner_lives_in_the_primary_not_the_calling_worktree() -> None:
    """A worktree is by construction a thing somebody deletes.

    Asserting the runner equals THIS file's sibling would pin the bug rather than the fix, because this
    test usually runs from a worktree too -- so the assertion is against the resolved primary instead.
    """
    p = plan()
    runner = Path(p["runner"])
    repo_root = Path(p["repoRoot"])

    assert runner.is_relative_to(repo_root), (
        f"scheduled runner {runner} is outside the primary {repo_root} -- "
        "the task would point at a path that disappears when the worktree is removed"
    )
    assert ".claude" not in runner.parts
    assert "worktrees" not in runner.parts


def test_the_exit_code_table_matches_prune_merged() -> None:
    """run-daily-prune.ps1 holds a SECOND copy of prune-merged.ps1's exit-code contract.

    Moving the logging inside that 1502-line safety-critical script is the deeper fix and belongs in its
    own change. Until then the copy is held shut here, so the duplication cannot drift silently -- which
    is the only thing that made it acceptable to write down twice.
    """
    prune_src = PRUNE.read_text(encoding="utf-8")
    runner_src = RUNNER.read_text(encoding="utf-8")

    declared = {
        int(m.group(2)) for m in re.finditer(r"^\$EXIT_(\w+)\s*=\s*(\d+)", prune_src, re.MULTILINE)
    }
    assert declared, (
        "found no $EXIT_* constants in prune-merged.ps1 -- this test's instrument is broken"
    )

    table = runner_src.split("$EXIT_MEANING = @{", 1)[1].split("}", 1)[0]
    covered = {int(m.group(1)) for m in re.finditer(r"^\s*(\d+)\s*=", table, re.MULTILINE)}

    assert covered == declared, (
        f"run-daily-prune.ps1 explains exit codes {sorted(covered)}, "
        f"prune-merged.ps1 defines {sorted(declared)}"
    )


def test_the_runners_own_exit_code_is_not_one_of_prune_merged() -> None:
    """The runner's deadline-stop code must mean only that.

    It replaces a 0 and nothing else, so its value need not rank against the others, but a value
    prune-merged.ps1 also returns would make a log's exit line ambiguous.
    """
    declared = {
        int(m.group(1))
        for m in re.finditer(
            r"^\$EXIT_\w+\s*=\s*(\d+)", PRUNE.read_text(encoding="utf-8"), re.MULTILINE
        )
    }
    found = re.search(r"^\$EXIT_DEADLINE = (\d+)", RUNNER.read_text(encoding="utf-8"), re.MULTILINE)
    assert found, "run-daily-prune.ps1 no longer declares $EXIT_DEADLINE"
    assert int(found.group(1)) not in declared, (found.group(1), sorted(declared))


@requires_windows
def test_json_registers_nothing() -> None:
    """A plan-only run must leave the task store untouched, under a name nothing else would claim."""
    p = plan("-TaskName", PROBE_TASK_NAME)
    assert p["taskName"] == PROBE_TASK_NAME

    probe = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"$t = Get-ScheduledTask -TaskName '{PROBE_TASK_NAME}' -ErrorAction SilentlyContinue; "
            "if ($t) { 'FOUND' } else { 'ABSENT' }",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert probe.stdout.strip() == "ABSENT", "-Json must not register a task"


def test_the_claudecode_guard_discriminates() -> None:
    """Paired arms on ONE variable, with DISJOINT reds.

    Both arms pass ``-Uninstall`` -- the only non-``-Json`` path that reaches past the guard and still
    changes nothing on a machine where the task was never registered. So the ONLY thing varying is
    ``CLAUDECODE``, and the two arms must fail differently rather than one failing and one passing for
    an unrelated reason.
    """
    refused = run("-Uninstall", "-TaskName", PROBE_TASK_NAME, claudecode=True)
    assert refused.returncode != 0, "must refuse from inside Claude Code"
    assert "Refusing to run inside Claude Code" in (refused.stderr + refused.stdout)

    allowed = run("-Uninstall", "-TaskName", PROBE_TASK_NAME, claudecode=False)
    assert "Refusing to run inside Claude Code" not in (allowed.stderr + allowed.stdout), (
        "the guard fired without CLAUDECODE -- it does not discriminate, it always throws"
    )


@requires_windows
def test_json_is_exempt_from_the_guard() -> None:
    """A separate claim from the one above: ``-Json`` registers nothing, so it stays usable in-session."""
    allowed = run("-Json", claudecode=True)
    assert allowed.returncode == 0, (
        "-Json must stay usable inside Claude Code: it registers nothing"
    )
    assert "Refusing" not in allowed.stderr


@requires_windows
@pytest.mark.parametrize(("args", "hours"), [((), 4), (("-TimeLimitHours", "7"), 7)])
def test_the_time_limit_reaches_the_plan_and_sets_the_runners_stop(
    args: tuple[str, ...], hours: int
) -> None:
    """One hour never finished: measured 2026-11-18, the run was killed mid-list by the old fixed limit.

    The default is 4. The runner's own stop must sit inside the limit, or the task is killed before the
    runner writes its summary; and it must follow an explicit limit rather than stay at the default's.
    """
    p = plan(*args)
    assert p["timeLimitHours"] == hours
    stop = p["stopAfterMinutes"]
    assert (hours - 1) * 60 < stop < hours * 60, "the runner must stop shortly before the limit"
    assert f"-StopAfterMinutes {stop}" in p["argument"]


@requires_windows
@pytest.mark.parametrize("hours", ["0", "-1", "13"])
def test_a_time_limit_out_of_range_is_refused(hours: str) -> None:
    proc = run("-Json", "-TimeLimitHours", hours)
    assert proc.returncode != 0, f"-TimeLimitHours {hours} was accepted: {proc.stdout}"
    assert "TimeLimitHours" in proc.stderr
    assert not proc.stdout.strip(), "a refused value must print no plan"


def test_the_registration_uses_the_time_limit_the_plan_reports() -> None:
    """Registration cannot be driven from a test, so the one line that builds its settings is read.

    The plan is only a preview if the registration reads the same variable; the old literal one-hour
    limit is the drift this pins shut.
    """
    src = INSTALLER.read_text(encoding="utf-8")
    (settings,) = [line for line in src.splitlines() if "New-ScheduledTaskSettingsSet" in line]
    assert "-ExecutionTimeLimit (New-TimeSpan -Hours $TimeLimitHours)" in settings, settings


@requires_windows
def test_the_plan_says_whether_the_primarys_runner_declares_the_stop() -> None:
    """Registration refuses on a false here, since forwarding an undeclared parameter fails binding."""
    p = plan()
    runner = Path(p["runner"])
    field = p["runnerDeclaresStopAfterMinutes"]
    if not runner.is_file():
        assert field is None
    else:
        assert field is ("StopAfterMinutes" in runner.read_text(encoding="utf-8"))


# A prune-merged.ps1 stand-in that reports the credential-prompt variables it inherited.
PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    '"stub prompt=$env:GIT_TERMINAL_PROMPT gcm=$env:GCM_INTERACTIVE"\n'
    "exit 0\n"
)


def copy_runner(
    tmp_path: Path, prune_stub: str = PRUNE_STUB, extra: dict[str, str] | None = None
) -> tuple[Path, Path, dict[str, str]]:
    """Copy the runner outside any repository, beside ``prune_stub`` as its prune-merged.ps1.

    Only the coord files the runner dot-sources without -RemoveFinishedClaudeWorktrees are copied;
    ``extra`` writes further files beside the runner. Returns the runner's path, the log directory and
    the environment to run it under. Nothing here reaches the real repository: git discovery stops at
    ``tmp_path`` and no GIT_* variable is inherited.
    """
    scripts = tmp_path / "copy" / "scripts"
    (scripts / "coord").mkdir(parents=True)
    for name in ("occupancy.ps1", "session-registry.ps1"):
        shutil.copy2(ROOT / "scripts" / "coord" / name, scripts / "coord" / name)
    (scripts / "worktree").mkdir()
    shutil.copy2(RUNNER, scripts / "worktree" / RUNNER.name)
    shutil.copy2(PROGRESS_WRITER, scripts / "worktree" / PROGRESS_WRITER.name)
    (scripts / "worktree" / PRUNE.name).write_text(prune_stub, encoding="utf-8")
    for name, text in (extra or {}).items():
        (scripts / "worktree" / name).write_text(text, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GCM_"))}
    env.pop("CLAUDECODE", None)
    env["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    return scripts / "worktree" / RUNNER.name, tmp_path / "logs", env


def read_log(log_dir: Path) -> str | None:
    logs = list(log_dir.glob("prune-*.log"))
    return logs[0].read_text(encoding="utf-8") if logs else None


def run_copied_runner(
    tmp_path: Path,
    *args: str,
    prune_stub: str = PRUNE_STUB,
    extra: dict[str, str] | None = None,
    env_extra: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str | None]:
    """Run a copy of the runner (see ``copy_runner``).

    Returns the process and the log text (None when no log was written).
    """
    runner, log_dir, env = copy_runner(tmp_path, prune_stub, extra)
    env.update(env_extra or {})
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(runner), "-LogDir", str(log_dir)]
        + list(args),
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    return proc, read_log(log_dir)


@requires_windows
def test_an_unhandled_error_in_the_runner_still_writes_an_exit_line(tmp_path: Path) -> None:
    """A throw after the log directory exists used to end the run with nothing in the log.

    Run without -RepoRoot outside any repository, resolving the primary throws. Before the trap no log
    line was written at all; now the log must name the error and its line, and end with an exit line.
    Nothing was attempted, so the code is 2, whose meaning promises that, not 1 ("attempted").
    """
    proc, text = run_copied_runner(tmp_path)
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert text is not None, f"the error left no log line: {proc.stderr}"
    assert "STOPPED on an unhandled error: Not inside a git repository" in text, text
    assert re.search(r"\(at .*run-daily-prune\.ps1:\d+\)", text), text
    assert re.search(r"^=== exit 2 \(REFUSED", text.splitlines()[-1]), text


# No deadline starts the prune child with `&`; a deadline starts it as a process waited on with a time
# limit. The tests that pin how the child is started run under both.
DEADLINES = pytest.mark.parametrize(
    "deadline", [[], ["-StopAfterMinutes", "10"]], ids=["no-deadline", "deadline"]
)


@requires_windows
@DEADLINES
def test_the_prune_run_cannot_wait_on_a_credential_prompt_and_is_bracketed(
    tmp_path: Path, deadline: list[str]
) -> None:
    """A scheduled run has nobody to answer a git credential prompt, so the child must not ask.

    A stub prune-merged.ps1 reports what it inherited. The markers either side of it are what tells a
    reader of a log that stops early whether it stopped inside that run.
    """
    proc, text = run_copied_runner(tmp_path, "-RepoRoot", str(tmp_path), *deadline)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert text is not None, proc.stderr
    lines = text.splitlines()
    assert "stub prompt=0 gcm=never" in lines, text
    stub_at = lines.index("stub prompt=0 gcm=never")
    assert lines[stub_at - 1] == "--- prune-merged.ps1 running ---", text
    assert re.match(r"--- prune-merged\.ps1 exit 0 at \d\d:\d\d:\d\d ---$", lines[stub_at + 1]), (
        text
    )
    assert re.match(r"=== exit 0 \(OK\) at \d\d:\d\d:\d\d ===$", lines[-1]), text


# A stub that reports what it inherited into the file $env:T_STARTED names, then waits long enough to
# be stopped part way. A file, not the log: the runner's log holds the stub's lines until it returns.
SLOW_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    '"stub prompt=$env:GIT_TERMINAL_PROMPT gcm=$env:GCM_INTERACTIVE" | Set-Content $env:T_STARTED\n'
    "Start-Sleep -Seconds 30\n"
    "exit 0\n"
)


@requires_windows
@pytest.mark.parametrize(
    ("before", "after"),
    [
        ({}, "after prompt=[] gcm=[] exists=False,False"),
        (
            {"GIT_TERMINAL_PROMPT": "1", "GCM_INTERACTIVE": "always"},
            "after prompt=[1] gcm=[always] exists=True,True",
        ),
    ],
    ids=["unset-before", "set-before"],
)
def test_a_hand_run_stopped_part_way_leaves_the_shells_prompt_variables_alone(
    tmp_path: Path, before: dict[str, str], after: str
) -> None:
    """A stop part way must not leave the prompt variables changed in the operator's shell.

    A hand run with ``&`` shares the caller's process. Here one pwsh stands in for that shell: the
    runner runs in a second runspace of it and is stopped with a runspace Stop while the stub
    prune-merged.ps1 is still running. Restored only in Exit-Run, both variables stayed set; the
    runner's `finally` now removes each that was unset before and puts back each value that was set,
    and the child still saw both as the runner set them.
    """
    runner, log_dir, env = copy_runner(tmp_path, SLOW_PRUNE_STUB)
    started = tmp_path / "stub-started.txt"
    env.update(
        {
            "T_RUNNER": str(runner),
            "T_LOGDIR": str(log_dir),
            "T_REPO": str(tmp_path),
            "T_STARTED": str(started),
            **before,
        }
    )
    script = (
        "$ps = [powershell]::Create().AddScript("
        "'& $env:T_RUNNER -LogDir $env:T_LOGDIR -RepoRoot $env:T_REPO'); "
        "$null = $ps.BeginInvoke(); $sw = [Diagnostics.Stopwatch]::StartNew(); "
        "while ($sw.Elapsed.TotalSeconds -lt 60 -and -not (Test-Path -LiteralPath $env:T_STARTED)) "
        "{ Start-Sleep -Milliseconds 100 }; "
        "$ps.Stop(); "
        '"state=$($ps.InvocationStateInfo.State) '
        "after prompt=[$env:GIT_TERMINAL_PROMPT] gcm=[$env:GCM_INTERACTIVE] "
        'exists=$(Test-Path Env:\\GIT_TERMINAL_PROMPT),$(Test-Path Env:\\GCM_INTERACTIVE)"'
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    assert started.is_file(), proc.stdout + proc.stderr
    assert started.read_text(encoding="utf-8").strip() == "stub prompt=0 gcm=never"
    assert "state=Stopped " in proc.stdout, f"the run must be stopped part way: {proc.stdout}"
    assert after in proc.stdout, proc.stdout + proc.stderr


# A prune-merged.ps1 stand-in that REFUSES the prune (exit 2, nothing attempted) and lists one finished
# tree for the -RemoveFinishedClaudeWorktrees step, in the receipt the runner names with -ReceiptPath.
REFUSING_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours, [string]$ReceiptPath)\n"
    "if ($ReceiptPath) {\n"
    '  \'{"fence":{"idleHours":24},"counts":{"reportOnlyHeld":0},"reportOnly":['
    '{"path":"X:/r/.claude/worktrees/a","claudeManaged":true,"branch":"b","whyFinished":"w"}]}\''
    " | Set-Content -LiteralPath $ReceiptPath\n"
    "}\n"
    '"stub refused"\n'
    "exit $(if ($env:T_PRUNE_EXIT) { [int]$env:T_PRUNE_EXIT } else { 2 })\n"
)

# A finished-worktree-removal.ps1 stand-in: every path comes back with the outcome $env:T_OUTCOME
# names, and with $env:T_THROW set the helper then throws, as an unexpected error part way would.
REMOVING_HELPER_STUB = (
    "function Assert-NoGitRedirect([string]$Who) { }\n"
    "function Invoke-FinishedWorktreeRemoval {\n"
    "  param([string]$Primary, [string[]]$Paths, [double]$IdleHours, [string[]]$Protect,"
    " [switch]$Apply, $StopAt)\n"
    "  foreach ($p in $Paths) {"
    " [pscustomobject]@{ Path = $p; Outcome = $env:T_OUTCOME; Reason = 'stub'; Command = 'stub' } }\n"
    "  if ($env:T_THROW) { throw 'stub failure after a row' }\n"
    "}\n"
)


@requires_windows
@pytest.mark.parametrize(
    ("apply", "outcome", "throw", "expected"),
    [
        (True, "REMOVED", False, 1),
        (True, "REMOVED", True, 1),
        (True, "FAILED", False, 1),
        (True, "FAILED", True, 1),
        (True, "DECLINED", False, 1),
        (True, "DECLINED", True, 1),
        (True, "ORPHANED", False, 3),
        (True, "ORPHANED", True, 3),
        # A tree the deadline left is a deadline stop, which never replaces the prune's 2.
        (True, "NOT-REACHED", False, 2),
        (True, "NOT-REACHED", True, 2),
        # Controls: nothing was attempted, so the prune's 2 stands.
        (True, "REFUSED", False, 2),
        (True, "REFUSED", True, 2),
        (False, "WOULD-REMOVE", False, 2),
        (False, "WOULD-REMOVE", True, 2),
    ],
)
def test_the_exit_code_says_nothing_was_attempted_only_when_that_is_true(
    tmp_path: Path, apply: bool, outcome: str, throw: bool, expected: int
) -> None:
    """2 promises nothing was attempted. A refused prune returns 2, but the step may then remove trees.

    Before, the normal end passed the prune's 2 through, and the trap's Max kept it; either way a run
    that removed a tree said it had attempted nothing. Now a REMOVED, FAILED or DECLINED row makes it 1,
    at the normal end and in the trap alike, and any other row leaves the 2.
    """
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        *(["-Apply"] if apply else []),
        "-RemoveFinishedClaudeWorktrees",
        prune_stub=REFUSING_PRUNE_STUB,
        extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB},
        env_extra={"T_OUTCOME": outcome, **({"T_THROW": "1"} if throw else {})},
    )
    assert text is not None, proc.stdout + proc.stderr
    assert "--- prune-merged.ps1 exit 2 at " in text, text
    assert f"{outcome:<12} X:/r/.claude/worktrees/a" in text, text
    if throw:
        assert "STOPPED on an unhandled error: stub failure after a row" in text, text
    assert proc.returncode == expected, proc.stdout + proc.stderr
    assert re.match(rf"=== exit {expected} \(", text.splitlines()[-1]), text


@requires_windows
@pytest.mark.parametrize(("throw", "expected"), [(False, 4), (True, 1)], ids=["clean", "throws"])
def test_a_tree_the_deadline_left_turns_only_a_clean_run_into_4(
    tmp_path: Path, throw: bool, expected: int
) -> None:
    """A deadline stop replaces a 0 and nothing else, an unhandled error after it included.

    The prune exits 0 and every tree comes back NOT-REACHED: the run exits 4, DEADLINE. With the helper
    then throwing, the trap's 1 is the code, since a real failure matters more than a partial run.
    """
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-Apply",
        "-RemoveFinishedClaudeWorktrees",
        prune_stub=REFUSING_PRUNE_STUB,
        extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB},
        env_extra={
            "T_OUTCOME": "NOT-REACHED",
            "T_PRUNE_EXIT": "0",
            **({"T_THROW": "1"} if throw else {}),
        },
    )
    assert text is not None, proc.stdout + proc.stderr
    assert "--- prune-merged.ps1 exit 0 at " in text, text
    assert "NOT-REACHED  X:/r/.claude/worktrees/a" in text, text
    assert proc.returncode == expected, proc.stdout + proc.stderr
    assert re.match(rf"=== exit {expected} \(", text.splitlines()[-1]), text


# A stub that reports the location it ran in and what its -RepoRoot resolved to.
WHERE_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    '"stub repo=$((Resolve-Path -LiteralPath $RepoRoot).ProviderPath)"\n'
    "exit 0\n"
)


@requires_windows
@DEADLINES
def test_a_relative_repo_root_resolves_against_the_callers_location(
    tmp_path: Path, deadline: list[str]
) -> None:
    """A hand run after Set-Location resolves -RepoRoot . where the caller stands, not where pwsh began.

    Without a deadline the prune child is started with `&`, which starts it in the caller's PowerShell
    location; with one, it is started as a process whose working directory is set to that location. A
    child started any other way can start in the process directory and prune a different repository.
    """
    runner, log_dir, env = copy_runner(tmp_path, WHERE_PRUNE_STUB)
    here = tmp_path / "here"
    here.mkdir()
    env.update({"T_RUNNER": str(runner), "T_LOGDIR": str(log_dir), "T_HERE": str(here)})
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Set-Location -LiteralPath $env:T_HERE; & $env:T_RUNNER -LogDir $env:T_LOGDIR -RepoRoot . "
            + " ".join(deadline),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    text = read_log(log_dir)
    assert text is not None, proc.stdout + proc.stderr
    assert f"stub repo={here}" in text.splitlines(), text


# A prune-merged.ps1 stand-in that hangs, as one waiting on a git prompt would. It prints a line on each
# stream, starts a grandchild that holds the output pipes and writes its pid to $env:T_GRANDCHILD, then
# sleeps.
HANGING_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours, [string]$ReceiptPath)\n"
    "'stub before the hang'\n"
    "[Console]::Error.WriteLine('stub stderr before the hang')\n"
    "$g = Start-Process -FilePath (Get-Process -Id $PID).Path -NoNewWindow -PassThru"
    " -ArgumentList '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 40'\n"
    "Set-Content -LiteralPath $env:T_GRANDCHILD -Value $g.Id\n"
    "Start-Sleep -Seconds 40\n"
    "'stub after the hang'\n"
    "exit 0\n"
)

TIMED_OUT_LINE = re.compile(
    r"^--- prune-merged\.ps1 TIMED OUT after \d+\.\d min, killed at \d\d:\d\d:\d\d ---$",
    re.MULTILINE,
)


def _kill_if_alive(pid_file: Path, since: float) -> bool:
    """True when the grandchild the hanging stub started was still running. Kills it either way."""
    if not pid_file.is_file():
        return False
    try:
        child = psutil.Process(int(pid_file.read_text(encoding="utf-8").strip()))
        # A recycled pid names some other process; only a pwsh started after the test began is ours.
        if "pwsh" not in child.name().lower() or child.create_time() < since:
            return False
        child.kill()
    except psutil.Error:
        return False
    return True


@requires_windows
@pytest.mark.parametrize(
    ("step", "apply", "expected"),
    [(False, False, 4), (True, False, 4), (False, True, 1)],
    ids=["prune-only", "with-step", "apply"],
)
def test_a_prune_run_past_the_deadline_is_killed_with_its_tree_and_the_run_still_exits(
    tmp_path: Path, step: bool, apply: bool, expected: int
) -> None:
    """A hung prune-merged.ps1 used to run on into Task Scheduler's kill, which writes nothing.

    With a 12-second deadline the stub is killed with its grandchild, the log keeps what it printed
    before the hang, then the TIMED OUT line, any later step's SKIPPED line, and the exit line. A dry
    run exits 4, DEADLINE. An -Apply prune killed part way attempted something and did not finish, so
    it exits 1, as the trap does for one. On origin/main the child ran its full 40 seconds and exited 0.
    """
    grandchild = tmp_path / "grandchild.pid"
    since = time.time() - 1
    try:
        proc, text = run_copied_runner(
            tmp_path,
            "-RepoRoot",
            str(tmp_path),
            "-StopAfterMinutes",
            "0.2",
            *(["-RemoveFinishedClaudeWorktrees"] if step else []),
            *(["-Apply"] if apply else []),
            prune_stub=HANGING_PRUNE_STUB,
            extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB} if step else None,
            env_extra={"T_GRANDCHILD": str(grandchild), "T_OUTCOME": "REMOVED"},
        )
    finally:
        grandchild_survived = _kill_if_alive(grandchild, since)
    assert text is not None, proc.stdout + proc.stderr
    assert grandchild.is_file(), f"the stub never reached its hang, so nothing was tested: {text}"
    assert not grandchild_survived, f"the kill missed the stub's own child: {text}"
    lines = text.splitlines()
    assert "stub before the hang" in lines, text
    assert "stub stderr before the hang" in lines, text
    assert "stub after the hang" not in lines, text
    assert TIMED_OUT_LINE.search(text), text
    assert "--- prune-merged.ps1 exit " not in text, text
    if step:
        assert (
            "=== finished .claude/worktrees: SKIPPED, prune-merged.ps1 was still running at the run's "
            "deadline (stopAfter="
        ) in text, text
        assert "listed finished:" not in text, text
    assert re.match(rf"=== exit {expected} \(.*\) at \d\d:\d\d:\d\d ===$", lines[-1]), text
    if expected == 4:
        assert lines[-1].startswith("=== exit 4 (DEADLINE -- "), text
    assert proc.returncode == expected, proc.stdout + proc.stderr
    assert not list((tmp_path / "logs").glob("prune-child-*")), "the logged output files were left"


# A stub that records each time it is started, with the parameters it was given, in $env:T_CALLS, and
# writes the REFUSING stub's one-row receipt when it is given -ReceiptPath. With $env:T_NO_RECEIPT set
# it writes none, as a prune run that stopped on an unhandled error would.
COUNTING_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours, [switch]$Json, [switch]$SkipGh,"
    " [string]$ReceiptPath)\n"
    "Add-Content -LiteralPath $env:T_CALLS -Value (@($PSBoundParameters.Keys | Sort-Object) -join ',')\n"
    "if ($ReceiptPath -and -not $env:T_NO_RECEIPT) {\n"
    '  \'{"fence":{"idleHours":24},"counts":{"reportOnlyHeld":0},"reportOnly":['
    '{"path":"X:/r/.claude/worktrees/a","claudeManaged":true,"branch":"b","whyFinished":"w"}]}\''
    " | Set-Content -LiteralPath $ReceiptPath\n"
    "}\n"
    "'stub pruned'\n"
    "exit 0\n"
)


@requires_windows
@DEADLINES
def test_the_step_takes_its_list_from_the_one_prune_run_and_never_scans_again(
    tmp_path: Path, deadline: list[str]
) -> None:
    """The step used to run prune-merged.ps1 a second time with -Json, a second full scan of every
    worktree (about 12 minutes on ~1,700 worktrees, 2026-12-04). Now the one prune run writes its
    receipt to the file the runner names, and the step reads the list from there.

    The stub counts its starts: exactly one, given -ReceiptPath and never -Json. The step still acts
    on the row the receipt lists, and the receipt file is gone afterwards.
    """
    calls = tmp_path / "calls.txt"
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-RemoveFinishedClaudeWorktrees",
        *deadline,
        prune_stub=COUNTING_PRUNE_STUB,
        extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB},
        env_extra={"T_OUTCOME": "WOULD-REMOVE", "T_CALLS": str(calls)},
    )
    assert text is not None, proc.stdout + proc.stderr
    starts = calls.read_text(encoding="utf-8").splitlines()
    assert len(starts) == 1, f"prune-merged.ps1 was started {len(starts)} times: {starts}"
    assert "ReceiptPath" in starts[0].split(","), starts
    assert "Json" not in starts[0].split(","), starts
    assert "listed finished: 1 under .claude/worktrees; 0 elsewhere" in text, text
    assert "(prune exit 0)" in text, text
    assert "WOULD-REMOVE X:/r/.claude/worktrees/a" in text, text
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not list((tmp_path / "logs").glob("prune-receipt-*")), "the receipt file was left"
    assert not list((tmp_path / "logs").glob("prune-child-*")), "the logged output files were left"


@requires_windows
@pytest.mark.parametrize(("apply", "expected"), [(False, 2), (True, 1)], ids=["dry-run", "apply"])
def test_a_prune_run_that_wrote_no_receipt_skips_the_step(
    tmp_path: Path, apply: bool, expected: int
) -> None:
    """No receipt is no list, never an empty one: the step attempts no tree and raises the code as the
    unreadable listing did (2 on a dry run; 1 under -Apply, where the prune may have removed siblings)."""
    calls = tmp_path / "calls.txt"
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-RemoveFinishedClaudeWorktrees",
        *(["-Apply"] if apply else []),
        prune_stub=COUNTING_PRUNE_STUB,
        extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB},
        env_extra={"T_OUTCOME": "REMOVED", "T_CALLS": str(calls), "T_NO_RECEIPT": "1"},
    )
    assert text is not None, proc.stdout + proc.stderr
    assert "  could not read the prune run's receipt (exit 0): " in text, text
    assert (
        "=== finished .claude/worktrees: SKIPPED, the finished list could not be read; "
        "no .claude/worktrees tree was attempted ==="
    ) in text, text
    assert "REMOVED" not in text, text
    assert len(calls.read_text(encoding="utf-8").splitlines()) == 1
    assert proc.returncode == expected, proc.stdout + proc.stderr


# The REFUSING stub's one finished row, with a line on stderr, which must be logged and kept out of the
# receipt whichever way the prune run was started, and 2,000 rows outside .claude/worktrees. Written as
# prune-merged.ps1 writes it, multi-line JSON, so the receipt parses only if every line keeps its place.
NOISY_LISTING_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours, [string]$ReceiptPath)\n"
    "[Console]::Error.WriteLine('stub listing warning')\n"
    "$rows = @([pscustomobject]@{ path = 'X:/r/.claude/worktrees/a'; claudeManaged = $true;"
    " branch = 'b'; whyFinished = 'w' })\n"
    '$rows += 1..2000 | ForEach-Object { [pscustomobject]@{ path = "X:/r/other/$_";'
    " claudeManaged = $false; branch = \"o$_\"; whyFinished = 'w' } }\n"
    "[pscustomobject]@{ fence = @{ idleHours = 24 }; counts = @{ reportOnlyHeld = 0 };"
    " reportOnly = $rows } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReceiptPath\n"
    '"stub refused"\n'
    "exit 2\n"
)


@requires_windows
@DEADLINES
def test_the_receipt_is_read_whichever_way_the_prune_run_was_started(
    tmp_path: Path, deadline: list[str]
) -> None:
    """Started either way, the receipt is parsed and the run's stderr is logged, not parsed."""
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-RemoveFinishedClaudeWorktrees",
        *deadline,
        prune_stub=NOISY_LISTING_STUB,
        extra={"finished-worktree-removal.ps1": REMOVING_HELPER_STUB},
        env_extra={"T_OUTCOME": "WOULD-REMOVE"},
    )
    assert text is not None, proc.stdout + proc.stderr
    assert "stub listing warning" in text.splitlines(), text
    assert "WOULD-REMOVE X:/r/.claude/worktrees/a" in text, text
    assert "listed finished: 1 under .claude/worktrees; 2000 elsewhere" in text, text
    assert "TIMED OUT" not in text, text
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert re.match(r"=== exit 2 \(REFUSED", text.splitlines()[-1]), text
    assert not list((tmp_path / "logs").glob("prune-child-*")), "the logged output files were left"
    assert not list((tmp_path / "logs").glob("prune-receipt-*")), "the receipt file was left"


# A stub that prints a progress line and an ordinary line on stderr, and one line on stdout.
PROGRESS_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    "[Console]::Error.WriteLine('[progress] stub: checked 50 of 100 (+1.0 s)')\n"
    "[Console]::Error.WriteLine('stub ordinary stderr')\n"
    "'stub stdout'\n"
    "exit 0\n"
)


#: Replaces this process's stderr with a writer that throws on every write, and proves that it throws.
THROWING_STDERR = (
    "$__w = [System.IO.StreamWriter]::new([System.IO.MemoryStream]::new()); $__w.Dispose(); "
    "[Console]::SetError($__w); $__threw = $false; "
    "try { [Console]::Error.WriteLine('probe') } catch { $__threw = $true }; "
    "if (-not $__threw) { throw 'control: the replaced stderr did not throw' }"
)


@requires_windows
@DEADLINES
def test_a_progress_write_that_throws_changes_neither_log_nor_exit_code(
    tmp_path: Path, deadline: list[str]
) -> None:
    """Every progress write is guarded, the echo of the child's lines included: with a stderr that
    throws on every write, the prune's exit 3 is still the run's code and the log still ends with it."""
    runner, log_dir, env = copy_runner(tmp_path, PROGRESS_PRUNE_STUB.replace("exit 0", "exit 3"))
    env.update({"T_RUNNER": str(runner), "T_LOGDIR": str(log_dir), "T_REPO": str(tmp_path)})
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"{THROWING_STDERR}; & $env:T_RUNNER -LogDir $env:T_LOGDIR -RepoRoot $env:T_REPO "
            f"{' '.join(deadline)}; exit $LASTEXITCODE",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    text = read_log(log_dir)
    assert text is not None, proc.stdout + proc.stderr
    assert "STOPPED" not in text, text
    assert "--- prune-merged.ps1 exit 3 at " in text, text
    assert re.match(r"=== exit 3 \(ORPHANED", text.splitlines()[-1]), text
    assert proc.returncode == 3, proc.stdout + proc.stderr


@requires_windows
def test_keep_logs_below_one_is_refused_before_anything_runs(tmp_path: Path) -> None:
    """-KeepLogs 0 would keep no logs."""
    proc, text = run_copied_runner(tmp_path, "-RepoRoot", str(tmp_path), "-KeepLogs", "0")
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "KeepLogs" in proc.stderr, proc.stderr
    assert text is None, text
    # Control: 1 is accepted.
    proc, text = run_copied_runner(tmp_path / "one", "-RepoRoot", str(tmp_path), "-KeepLogs", "1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert text is not None


# A stub that writes a receipt temp file into the log directory while the run is going, as a concurrent
# prune run between its write and its rename would leave one.
LIVE_TMP_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    "Set-Content -LiteralPath (Join-Path $env:T_LOGDIR '.prune-receipt-live.json.b.tmp') -Value 'live'\n"
    "'stub pruned'\n"
    "exit 0\n"
)


@requires_windows
def test_the_trim_removes_only_receipt_files_older_than_24_hours(tmp_path: Path) -> None:
    """A killed run leaves `prune-receipt-*.json`, or `.prune-receipt-*.tmp` if killed between the
    write and the rename. They are not counted against -KeepLogs, since a count reaches a concurrent
    run's live file: each run removes only those last written more than 24 hours before it started.
    Ones from an hour ago, one written during the run, and any other file beside them are kept, even
    with -KeepLogs 1, which a count would have applied to the two recent receipts."""
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    now = time.time()
    files = {
        "old_json": (log_dir / "prune-receipt-1-a.json", now - 25 * 3600),
        "old_tmp": (log_dir / ".prune-receipt-1-a.json.a.tmp", now - 25 * 3600),
        "recent_json": (log_dir / "prune-receipt-2-b.json", now - 3600),
        "recent_json2": (log_dir / "prune-receipt-3-c.json", now - 3600),
        "recent_tmp": (log_dir / ".prune-receipt-2-b.json.b.tmp", now - 3600),
        "other": (log_dir / ".other.tmp", now - 25 * 3600),
    }
    for path, when in files.values():
        path.write_text("x", encoding="utf-8")
        os.utime(path, (when, when))
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-KeepLogs",
        "1",
        prune_stub=LIVE_TMP_PRUNE_STUB,
        env_extra={"T_LOGDIR": str(log_dir)},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert text is not None
    live = log_dir / ".prune-receipt-live.json.b.tmp"
    assert live.is_file(), "anti-vacuity: the stub wrote no live temp file"
    assert not files["old_json"][0].exists(), "a receipt older than 24 hours was left"
    assert not files["old_tmp"][0].exists(), "a temp file older than 24 hours was left"
    for key in ("recent_json", "recent_json2", "recent_tmp", "other"):
        assert files[key][0].exists(), f"{key} was deleted"


def test_the_wait_loop_and_kill_path_do_no_console_io() -> None:
    """A console write can block (a QuickEdit selection), and a blocked write in the wait loop or the
    kill path would hold the deadline kill and lose the TIMED OUT record. The echo runs on its own
    runspace; from the loop to the log write the runner writes nothing to the console, and a killed
    child's echo is stopped quietly before the log write."""
    src = RUNNER.read_text(encoding="utf-8")
    body = src[src.index("function Invoke-BoundedPrune(") :]
    path = body[body.index("while (-not $p.WaitForExit(250)) {") :]
    path = path[: path.index("$logged = $true")]
    for console_io in (
        "Write-ProgressText",
        "Write-RunProgress",
        "[Console]::Error.",
        "[Console]::Out.",
        "[Console]::Write",
        "Write-Host",
        "Write-Error",
        "Show-ChildProgress",
    ):
        assert console_io not in path, console_io
    assert "if ($timedOut) { Stop-ChildProgressEcho $echo -Quiet; $echo = $null }" in path
    assert path.index("Stop-ChildProgressEcho $echo -Quiet") < path.index("Add-Content")
    # In the finally, the kill runs first, as on origin/main; the echo is stopped only after it.
    cleanup = body[body.index("    finally {\n        try {\n            # Reached on a throw") :]
    cleanup = cleanup[: cleanup.index("\n    }\n")]
    assert cleanup.index("try { $p.Kill($true) }") < cleanup.index(
        "Stop-ChildProgressEcho $echo -Quiet"
    )
    # Anti-vacuity: the slice holds the kill.
    assert "$p.Kill($true)" in path


# A stand-in that prints a progress line every 100 ms and never exits, so the echo is running when the
# deadline kill lands.
PROGRESS_HANGING_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    "'stub before the hang'\n"
    "$i = 0\n"
    'while ($true) { $i++; [Console]::Error.WriteLine("[progress] stub: tick $i");'
    " [Console]::Error.Flush(); Start-Sleep -Milliseconds 100 }\n"
)


@requires_windows
def test_a_deadline_kill_with_the_echo_running_still_logs_timed_out_and_the_exit_line(
    tmp_path: Path,
) -> None:
    """With the echo busy at the deadline, the kill still lands, the log gets the TIMED OUT line and
    then the exit line, the progress lines reached the console, and none of them is in the log."""
    proc, text = run_copied_runner(
        tmp_path,
        "-RepoRoot",
        str(tmp_path),
        "-StopAfterMinutes",
        "0.1",
        prune_stub=PROGRESS_HANGING_PRUNE_STUB,
    )
    assert text is not None, proc.stdout + proc.stderr
    lines = text.splitlines()
    assert "stub before the hang" in lines, text
    timed_out = [i for i, line in enumerate(lines) if TIMED_OUT_LINE.match(line)]
    assert len(timed_out) == 1, text
    assert re.match(r"=== exit 4 \(DEADLINE -- .*\) at \d\d:\d\d:\d\d ===$", lines[-1]), text
    assert timed_out[0] < len(lines) - 1, text
    assert "[progress] stub: tick 1" in proc.stderr.splitlines(), proc.stderr
    assert "[progress]" not in text, text
    # The stop's own console line is held until Exit-Run has logged the exit line, then printed.
    assert re.search(
        r"^\[progress\] run-daily-prune: prune run: stopped, prune-merged\.ps1 was still running",
        proc.stderr,
        re.MULTILINE,
    ), proc.stderr
    assert proc.returncode == 4, proc.stdout + proc.stderr
    assert not list((tmp_path / "logs").glob("prune-child-*")), "the logged output files were left"


def test_a_deadline_stop_writes_no_console_line_before_the_exit_line() -> None:
    """Every progress line on a stop path is held (Write-StopProgress), and Exit-Run queues the held
    lines only after it has written the exit line, so the console shows them in the log's order."""
    src = RUNNER.read_text(encoding="utf-8")
    exit_run = src[src.index("function Exit-Run(") :]
    exit_run = exit_run[: exit_run.index("\n}\n")]
    assert exit_run.index("Add-Content -LiteralPath $log") < exit_run.index(
        "foreach ($held in @($deferredProgress)) { Write-RunProgress $held }"
    )
    for held in (
        'Write-StopProgress "prune run: not started, $stopReason"',
        'if ($stopReason) { Write-StopProgress "prune run: stopped, $stopReason" }',
        'Write-StopProgress "finished step: skipped, $stopReason"',
    ):
        assert held in src, held
    # No direct progress line names a stop. The runner has 8 Write-RunProgress lines; the guard keeps
    # the walk from passing on none.
    progress_lines = [line.strip() for line in src.splitlines() if "Write-RunProgress" in line]
    assert len(progress_lines) >= 8, progress_lines
    direct = [line for line in progress_lines if "stopReason" in line or "stopped" in line]
    assert direct == [], direct


#: A direct console write: any of these on a line that is not a comment.
_CONSOLE_WRITE = re.compile(
    r"\[Console\]::(?:Error|Out)\.Write|\[Console\]::Write|\bWrite-Host\b|\bOut-Host\b"
    r"|\$host\.UI\.Write",
    re.IGNORECASE,
)


def _console_writes(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#") and _CONSOLE_WRITE.search(line)
    ]


def test_every_progress_write_goes_through_the_queue() -> None:
    """The runner and the finished step never write to the console themselves: every progress line,
    the runner's phase lines, the held stop lines, the child echo and the step's `$say`, is queued, and
    the one console write left is the background writer thread's in progress-writer.ps1. Write-Error on
    the kill-failed and trap paths is not a progress write and is not counted."""
    # Positive control: the scan catches each form of a direct write.
    for direct in (
        "    try { [Console]::Error.WriteLine($Line) } catch { $null = $_ }",
        "[Console]::Out.Write('x')",
        "[Console]::WriteLine('x')",
        "Write-Host 'x'",
        "$Host.UI.WriteLine('x')",
    ):
        assert _console_writes(direct) == [direct.strip()], direct
    assert _console_writes("# [Console]::Error.WriteLine('a comment')") == []

    for script in (RUNNER, FINISHED_HELPER, PROGRESS_WRITER):
        assert _console_writes(script.read_text(encoding="utf-8")) == [], script.name
    # The one console write is the writer thread's, in the C# it compiles: a background thread
    # draining the queue.
    writer = PROGRESS_WRITER.read_text(encoding="utf-8")
    assert writer.count("Console.Error.WriteLine(") == 1
    assert "foreach (string line in _queue.GetConsumingEnumerable())" in writer
    assert "IsBackground = true" in writer

    runner = RUNNER.read_text(encoding="utf-8")
    assert "try { Write-QueuedProgress $Line } catch { $null = $_ }" in runner
    assert "try { $null = $Sync.Queue.TryAdd($line) } catch { $null = $_ }" in runner
    helper = FINISHED_HELPER.read_text(encoding="utf-8")
    assert 'try { Write-QueuedProgress "[progress] finished-worktree-removal: ' in helper


#: Replaces this process's stderr with a writer on a pipe nobody reads, filled first, so every later
#: write blocks; and proves the fill itself is still blocked.
BLOCKED_STDERR = (
    "$__pipe = [System.IO.Pipes.AnonymousPipeServerStream]::new('Out', 'None'); "
    "$__fill = $__pipe.WriteAsync([byte[]]::new(4MB), 0, 4MB); "
    "if ($__fill.Wait(1000)) { throw 'control: the pipe took 4 MB, so writes would not block' }; "
    "$__w = [System.IO.StreamWriter]::new($__pipe); $__w.AutoFlush = $true; "
    "[Console]::SetError($__w)"
)


@requires_windows
@DEADLINES
def test_the_runner_exits_while_the_progress_writer_is_blocked(
    tmp_path: Path, deadline: list[str]
) -> None:
    """With every console write blocked, the run still logs its exit line and exits with its code:
    the writer is given at most 2 s at exit and then abandoned. Writing on the main thread, the run
    would hang at its first progress line until the subprocess timeout."""
    runner, log_dir, env = copy_runner(tmp_path, PROGRESS_PRUNE_STUB)
    env.update({"T_RUNNER": str(runner), "T_LOGDIR": str(log_dir), "T_REPO": str(tmp_path)})
    started = time.monotonic()
    proc = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"{BLOCKED_STDERR}; & $env:T_RUNNER -LogDir $env:T_LOGDIR -RepoRoot $env:T_REPO "
            f"{' '.join(deadline)}; exit $LASTEXITCODE",
        ],
        capture_output=True,
        text=True,
        timeout=90,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    elapsed = time.monotonic() - started
    text = read_log(log_dir)
    assert text is not None, proc.stdout + proc.stderr
    assert re.match(r"=== exit 0 \(OK\)", text.splitlines()[-1]), text
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "control:" not in proc.stderr, proc.stderr
    # Nothing reached the real stderr: every progress line was queued for the blocked writer.
    assert "[progress]" not in proc.stderr, proc.stderr
    assert elapsed < 60, elapsed


@requires_windows
@DEADLINES
def test_the_runner_completes_when_the_writer_cannot_be_compiled(
    tmp_path: Path, deadline: list[str]
) -> None:
    """A refused or failed Add-Type leaves the writer type absent: progress is dropped and the run
    completes with its own exit code and exit line. The control proves the broken copy really leaves
    the type absent."""
    runner, log_dir, env = copy_runner(tmp_path, PROGRESS_PRUNE_STUB)
    broken = runner.parent / PROGRESS_WRITER.name
    source = broken.read_text(encoding="utf-8")
    marker = "public sealed class ProgressWriter"
    assert marker in source
    broken.write_text(
        source.replace(marker, "public sealed class ProgressWriter : NoSuchBase"), "utf-8"
    )

    control = subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f". '{broken}'; if ('MessageFoundryWorktree.ProgressWriter' -as [type]) {{ 'present' }} "
            "else { 'absent' }; Write-QueuedProgress 'dropped'; Start-ProgressWriter",
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    assert control.returncode == 0, control.stdout + control.stderr
    assert control.stdout.split() == ["absent", "False"], control.stdout + control.stderr

    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(runner), "-LogDir", str(log_dir)]
        + ["-RepoRoot", str(tmp_path), *deadline],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    text = read_log(log_dir)
    assert text is not None, proc.stdout + proc.stderr
    assert re.match(r"=== exit 0 \(OK\)", text.splitlines()[-1]), text
    assert "stub stdout" in text.splitlines(), text
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[progress]" not in proc.stderr, proc.stderr


@requires_windows
@DEADLINES
def test_progress_lines_reach_the_console_and_stay_out_of_the_log(
    tmp_path: Path, deadline: list[str]
) -> None:
    """The child's `[progress] ` lines are echoed to the runner's stderr, started either way, and the
    runner prints its own phase lines with the elapsed time; none of them is written to the log, which
    keeps every other line it kept before."""
    proc, text = run_copied_runner(
        tmp_path, "-RepoRoot", str(tmp_path), *deadline, prune_stub=PROGRESS_PRUNE_STUB
    )
    assert text is not None, proc.stdout + proc.stderr
    assert "[progress] stub: checked 50 of 100 (+1.0 s)" in proc.stderr.splitlines(), proc.stderr
    assert re.search(
        r"^\[progress\] run-daily-prune: prune run: started \(mode DRYRUN\) \(\+\d+\.\d s\)$",
        proc.stderr,
        re.MULTILINE,
    ), proc.stderr
    assert re.search(
        r"^\[progress\] run-daily-prune: prune run: done, exit 0 \(\+\d+\.\d s\)$",
        proc.stderr,
        re.MULTILINE,
    ), proc.stderr
    assert re.search(r"^\[progress\] run-daily-prune: done, exit 0 \(OK\)", proc.stderr, re.M)
    assert "[progress]" not in text, text
    lines = text.splitlines()
    assert "stub ordinary stderr" in lines, text
    assert "stub stdout" in lines, text
    assert proc.returncode == 0, proc.stdout + proc.stderr


# A stub that prints a line, records its pid in $env:T_STARTED, then waits long enough to be stopped.
STOPPABLE_PRUNE_STUB = (
    "param([string]$RepoRoot, [switch]$Apply, [double]$IdleHours)\n"
    "'stub printed before the stop'\n"
    "Set-Content -LiteralPath $env:T_STARTED -Value $PID\n"
    "Start-Sleep -Seconds 40\n"
    "exit 0\n"
)


@requires_windows
def test_a_hand_run_stopped_on_the_deadline_path_kills_the_child_and_keeps_its_output(
    tmp_path: Path,
) -> None:
    """A Stop part way through a bounded run must not leave the child running or lose its output.

    The runner runs in a second runspace and is stopped while the stub waits. The bounded run's
    finally kills the child, and the output file is kept, because its lines never reached the log.
    """
    runner, log_dir, env = copy_runner(tmp_path, STOPPABLE_PRUNE_STUB)
    started = tmp_path / "stub-started.txt"
    env.update(
        {
            "T_RUNNER": str(runner),
            "T_LOGDIR": str(log_dir),
            "T_REPO": str(tmp_path),
            "T_STARTED": str(started),
        }
    )
    script = (
        "$ps = [powershell]::Create().AddScript("
        "'& $env:T_RUNNER -LogDir $env:T_LOGDIR -RepoRoot $env:T_REPO -StopAfterMinutes 10'); "
        "$null = $ps.BeginInvoke(); $sw = [Diagnostics.Stopwatch]::StartNew(); "
        "while ($sw.Elapsed.TotalSeconds -lt 60 -and -not (Test-Path -LiteralPath $env:T_STARTED)) "
        "{ Start-Sleep -Milliseconds 100 }; "
        "Start-Sleep -Milliseconds 500; $ps.Stop(); "
        '"state=$($ps.InvocationStateInfo.State)"'
    )
    since = time.time() - 1
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        cwd=tmp_path,
        check=False,
    )
    try:
        assert started.is_file(), proc.stdout + proc.stderr
        assert "state=Stopped" in proc.stdout, proc.stdout + proc.stderr
        survived = _kill_if_alive(started, since)
        assert not survived, "the stopped run left its prune-merged.ps1 child running"
        kept = list(log_dir.glob("prune-child-*.out.txt"))
        assert kept, (
            f"the child's output was deleted before it was logged: {list(log_dir.iterdir())}"
        )
        assert "stub printed before the stop" in kept[0].read_text(encoding="utf-8"), kept
    finally:
        _kill_if_alive(started, since)
