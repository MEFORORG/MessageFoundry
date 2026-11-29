# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The worktree gate reads a word the way the shell joins and unquotes it, and more of rule 3c's spellings.

* BACKLOG #5655 step 7 and #5642's harm -- a ``-C`` path spelled ``$'<p>'``, ``''<p>`` or ``<p>''``
  named a path no reader saw. The step's other two forms, a ``-C`` re-quoted inside a ``bash -c``
  payload, stay ALLOWED and stay pinned as known gaps in
  tests/test_worktree_gate_quoted_and_every_invocation.py.
* BACKLOG #5643 added item 2 -- rule 3d's victim splits cut at a separator inside quotes, and its
  tokenizer split a word quoted in part, kept a posix escape's backslash and read ``$'...'`` as a bare
  ``$``, so a governed linked worktree could be removed or moved.
* BACKLOG #5588, through #8240 items 47 to 50 -- rule 3c did not read GIT_CONFIG_COUNT,
  GIT_CONFIG_KEY_<n> and GIT_CONFIG_PARAMETERS, a whole disarmed section (``--remove-section``,
  ``--rename-section``), a key spelled with an empty quote or an escape, or a ``-C`` behind a ``config``
  word inside a ``-c foo.config=1`` value.

Every ``DENIED`` row was measured ALLOW on origin/main 2c5ee633840 and is DENY with this change; the
hook's Read-ShellWords, Get-JoinedWordsReading, Get-ShellWordVictims and rule 3c notes say how. Each
reading is added after the ones the gate made before, so it can only add a deny. ``ALREADY_DENIED``
pins the plain spellings that origin/main denied too, as controls that the rig reaches a governed
repository, and ``ALLOWED`` keeps a gate that denied everything from passing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_worktree_gate import assert_denied, run_gate
from tests.test_worktree_gate_hijack import _make_repo, shell

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or shutil.which("git") is None,
    reason="needs pwsh (PowerShell 7) and git on PATH",
)

_DISARM = "core." + "hooksPath /nope"
_HOOKS = "core." + "hooksPath"


@pytest.fixture
def rig(tmp_path: Path) -> SimpleNamespace:
    """A governed primary with a linked worktree, an UNGOVERNED repository, and separator-named dirs.

    The victim paths below climb out of a directory whose name holds a separator, so git needs it to
    exist; a name Windows cannot hold (`|`) is skipped there, where git reads the path lexically.
    """
    r = _make_repo(tmp_path, "Primary")
    outside = tmp_path / "Outside"
    for repo in (outside, tmp_path / "Primary copy"):
        subprocess.run(
            ["git", "init", "-q", "-b", "main", str(repo)], check=True, capture_output=True
        )
    for name in ("x;y", "x&&y", "x's;y", "x|y", "x||y"):
        try:
            (tmp_path / name).mkdir()
        except OSError:
            if os.name != "nt":
                raise
    r.outside = outside
    r.tmp = tmp_path
    return r


def _fmt(rig: SimpleNamespace, template: str) -> str:
    return template.format(
        p=rig.primary.as_posix(),
        tmp=rig.tmp.as_posix(),
        wt=rig.wt.as_posix(),
        o=rig.outside.as_posix(),
        k=_DISARM,
        h=_HOOKS,
    )


def _cwd(rig: SimpleNamespace, where: str) -> Path:
    return {"primary": rig.primary, "outside": rig.outside}[where]


#: (template, cwd, tool, text in the refusal). Each was ALLOW on origin/main 2c5ee633840.
DENIED: list[tuple[str, str, str, str]] = [
    # BACKLOG #5655 step 7: a -C path the shell joins from an empty quote or ANSI-C quoting.
    ("git -C $'{p}' reset --hard", "outside", "Bash", "SHARED PRIMARY"),
    ("git -C ''{p} reset --hard", "outside", "Bash", "SHARED PRIMARY"),
    ("git -C {p}'' reset --hard", "outside", "Bash", "SHARED PRIMARY"),
    ("git -C $'{p}' config {k}", "outside", "Bash", "SHARED git"),
    ("git -C ''{p} config {k}", "outside", "Bash", "SHARED git"),
    # BACKLOG #5643 added item 2: rule 3d's victim, quoted in part, ANSI-C, escaped, or holding a
    # separator inside quotes.
    ('git worktree remove "{tmp}/x;y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    ('git worktree remove "{tmp}/x;y"/../Primary-wt', "primary", "Bash", "worktree remove"),
    ('git worktree remove "{tmp}/Primary-"wt', "primary", "Bash", "worktree remove"),
    ("git worktree remove {tmp}/'Primary-wt'", "primary", "Bash", "worktree remove"),
    ("git worktree remove $'{wt}'", "primary", "Bash", "worktree remove"),
    ("git worktree remove {tmp}/x\\;y/../Primary-wt", "primary", "Bash", "worktree remove"),
    ('git worktree remove "{tmp}/x|y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    ('git worktree remove "{tmp}/x||y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    ('git worktree remove "{tmp}/x&&y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    ('git worktree move "{tmp}/x;y/../Primary-wt" {tmp}/moved', "primary", "Bash", "worktree move"),
    ('git worktree remove --force "{tmp}/x;y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    ('git worktree remove -- "{tmp}/x;y/../Primary-wt"', "primary", "Bash", "worktree remove"),
    (
        "git worktree remove '{tmp}/x''s;y/../Primary-wt'",
        "primary",
        "PowerShell",
        "worktree remove",
    ),
    ('git worktree remove "{tmp}/x;y/../Primary-wt"', "primary", "PowerShell", "worktree remove"),
    # #8240 item 47: git's environment form of `-c`.
    (
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope git commit -m x",
        "primary",
        "Bash",
        "SHARED git",
    ),
    ("GIT_CONFIG_PARAMETERS=\"'{h}=/nope'\" git commit -m x", "primary", "Bash", "SHARED git"),
    (
        "export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope; git commit -m x",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.st GIT_CONFIG_VALUE_0=x git st",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope git -C {p} commit -m x",
        "outside",
        "Bash",
        "SHARED git",
    ),
    (
        "$env:GIT_CONFIG_PARAMETERS=\"'{h}=/nope'\"; git commit -m x",
        "primary",
        "PowerShell",
        "SHARED git",
    ),
    (
        "$env:GIT_CONFIG_COUNT=1; $env:GIT_CONFIG_KEY_0='{h}'; "
        "$env:GIT_CONFIG_VALUE_0='/nope'; git commit -m x",
        "primary",
        "PowerShell",
        "SHARED git",
    ),
    # #8240 item 48: a whole section on the disarm list, removed or renamed.
    ("git config --remove-section core", "primary", "Bash", "changing 'core'"),
    ("git config --rename-section core x", "primary", "Bash", "changing 'core'"),
    ("git config --rename-section x core", "primary", "Bash", "changing 'core'"),
    ("git config remove-section core", "primary", "Bash", "changing 'core'"),
    ("git config rename-section core x", "primary", "Bash", "changing 'core'"),
    ("git config --remove-section include", "primary", "Bash", "changing 'include'"),
    ("git config --local --remove-section core", "primary", "Bash", "changing 'core'"),
    ("git config --remove-section 'core'", "primary", "Bash", "changing 'core'"),
    ("git -C {p} config --remove-section core", "outside", "Bash", "changing 'core'"),
    ("git config --remove-section core", "primary", "PowerShell", "changing 'core'"),
    # #8240 item 49: a key the shell joins from an empty quote or an escape.
    ('git config core.hooks""Path /nope', "primary", "Bash", "SHARED git"),
    ("git config core.hooks''Path /nope", "primary", "Bash", "SHARED git"),
    ("git config core.hooks\\Path /nope", "primary", "Bash", "SHARED git"),
    ("git config core\\.hooksPath /nope", "primary", "Bash", "SHARED git"),
    ("git config core.hooks''Path /nope", "primary", "PowerShell", "SHARED git"),
    ("git config core.hooks`Path /nope", "primary", "PowerShell", "SHARED git"),
    ('git config core.hooks""Path /nope', "primary", "PowerShell", "SHARED git"),
    # Review round 4759b9781c: spellings the first build of these readings still allowed.
    (
        "git -c foo.config=1 -C '{p}' config --remove-section core",
        "outside",
        "Bash",
        "changing 'core'",
    ),
    ("(git config --remove-section core)", "primary", "Bash", "changing 'core'"),
    ("(git config --remove-section core)", "primary", "PowerShell", "changing 'core'"),
    ("git config --remove-section core>/dev/null", "primary", "Bash", "changing 'core'"),
    ("git config --remove-section --local core", "primary", "Bash", "changing 'core'"),
    ("git config --rem core", "primary", "Bash", "changing 'core'"),
    ("git config --rename-section --local x core", "primary", "Bash", "changing 'core'"),
    ("git config --rename-section x alias", "primary", "Bash", "changing 'alias'"),
    (
        'env "GIT_CONFIG_COUNT=1" "GIT_CONFIG_KEY_0={h}" "GIT_CONFIG_VALUE_0=/nope" git commit -m x',
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "GIT_CONFIG_PARAMETERS=\"'user.name=a' '{h}=/nope'\" git commit -m x",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooks''Path GIT_CONFIG_VALUE_0=/nope git commit -m x",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope bash -c 'git commit -m x'",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "${{env:GIT_CONFIG_KEY_0}}='{h}'; $env:GIT_CONFIG_COUNT=1; "
        "$env:GIT_CONFIG_VALUE_0='/nope'; git commit -m x",
        "primary",
        "PowerShell",
        "SHARED git",
    ),
    ("echo $(date); git -C ''{p} reset --hard", "outside", "Bash", "SHARED PRIMARY"),
    (
        'git worktree remove "{tmp}/x;y/../Primary-wt" ${{X}}',
        "primary",
        "Bash",
        "worktree remove",
    ),
    (
        'git worktree remove "{tmp}/x;y/../Primary-wt" <<EOF',
        "primary",
        "Bash",
        "worktree remove",
    ),
    # Review round 754f52048c.
    ("git config --remove-section --file .git/config core", "primary", "Bash", "changing 'core'"),
    (
        "if true; then GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope git commit -m x; fi",
        "primary",
        "Bash",
        "SHARED git",
    ),
    (
        "env -u FOO GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0={h} GIT_CONFIG_VALUE_0=/nope git commit -m x",
        "primary",
        "Bash",
        "SHARED git",
    ),
    # #8240 item 50: a `config` word inside a `-c` value hid the `-C` after it.
    ("git -c foo.config=1 -C '{p}' config {k}", "outside", "Bash", "SHARED git"),
]

#: (template, cwd, tool). Denied on origin/main too: controls that the rig reaches a governed repo.
ALREADY_DENIED: list[tuple[str, str, str]] = [
    ("git -C '{p}' reset --hard", "outside", "Bash"),
    ("git worktree remove {wt}", "primary", "Bash"),
    ("git worktree remove {wt}", "primary", "PowerShell"),
    ("git config {k}", "primary", "Bash"),
    ("git -c foo.config=1 -C {p} config {k}", "outside", "Bash"),
    # #8240 item 46: a disarm inside a substitution, refused on origin/main through engine PR 3189's
    # rewrites; pinned here because that item is adjudicated on these rows.
    ("echo $(git config {k})", "primary", "Bash"),
    ("echo `git config {k}`", "primary", "Bash"),
    ("cat <(git config {k})", "primary", "Bash"),
    ("echo $(git config {k})", "primary", "PowerShell"),
    # BACKLOG #5655 step 1, as its row words it: ALLOW when engine PR 2948 merged, DENY on origin/main.
    ("git -C '{p}' -c user.name=$(git log -1 --format=%an) config {k}", "outside", "Bash"),
]

#: (template, cwd, tool). ALLOW on origin/main and with this change.
ALLOWED: list[tuple[str, str, str]] = [
    ("git log --format='%H %s'", "primary", "Bash"),
    ("git commit -m 'fix: x'", "primary", "Bash"),
    ('git commit -m "it\'s done"', "primary", "Bash"),
    ("git log --grep 'a''b'", "primary", "Bash"),
    ("echo core.hooks''Path", "primary", "Bash"),
    ("git commit -m 'core.hooks''Path is bad'", "primary", "Bash"),
    ("git config --remove-section user", "primary", "Bash"),
    ("git config --rename-section foo bar", "primary", "Bash"),
    ("git config --rename-section core.x y", "primary", "Bash"),
    (
        "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=user.name GIT_CONFIG_VALUE_0=x git commit -m x",
        "primary",
        "Bash",
    ),
    ("git -c foo.config=1 log", "primary", "Bash"),
    # Removing or renaming away the alias section is not refused in general, though it can
    # un-shadow a same-named alias from another scope, which the gate does not check.
    ("git config --remove-section alias", "primary", "Bash"),
    ("git config --rename-section alias aliases-old", "primary", "Bash"),
    # A mention of the variable that is no assignment sets nothing (review round 4759b9781c).
    ("grep -rn GIT_CONFIG_KEY_0={h} tests && git diff --stat", "primary", "Bash"),
    ("echo GIT_CONFIG_KEY_0={h}; git status", "primary", "Bash"),
    ("MY_GIT_CONFIG_KEY_0={h} git status", "primary", "Bash"),
    ('git commit -m "then export GIT_CONFIG_KEY_0={h}"', "primary", "Bash"),
    # A quoted mention of the variable sets nothing, so it is not read as git's `-c`.
    ("echo 'GIT_CONFIG_KEY_0={h}'; git status", "primary", "Bash"),
    ("git status ; echo 'git worktree remove x'", "primary", "Bash"),
    ("git log --format='%H %s'", "primary", "PowerShell"),
    ("git commit -m 'it''s'", "primary", "PowerShell"),
    ("git config --remove-section user", "primary", "PowerShell"),
    ("Write-Output core.hooks''Path", "primary", "PowerShell"),
    ("git -C '{o}' config {k}", "outside", "Bash"),
    ("git -c foo.config=1 -C '{o}' config {k}", "outside", "Bash"),
    ("git -C $'{o}' reset --hard", "outside", "Bash"),
    ("git -C ''{o} reset --hard", "outside", "Bash"),
    ('git worktree remove "{tmp}/x;y/../Outside"', "outside", "Bash"),
    (
        "GIT_CONFIG_KEY_0={h} GIT_CONFIG_COUNT=1 GIT_CONFIG_VALUE_0=x git -C {o} commit -m x",
        "outside",
        "Bash",
    ),
    ("git -C {o} config --remove-section core", "outside", "Bash"),
    # PowerShell ends a word that starts with a quote at its closing quote, so these pass `<path>-`
    # and `wt`, or an empty argument and `<p>`. The second holds only while
    # $PSNativeCommandArgumentPassing is not Legacy; under Legacy the empty argument is dropped and the
    # command runs against the primary, so that row pins the gate's ALLOW, not a safe command.
    ('git worktree remove "{tmp}/Primary-"wt', "primary", "PowerShell"),
    ("git -C ''{p} reset --hard", "outside", "PowerShell"),
    # A blank inside the joined word: `<p> copy` is another repository, and the joined reading
    # leaves such a word as given rather than read `<p>` off a double-quoted spelling.
    ("git -C {p}' copy' reset --hard", "outside", "Bash"),
]


@pytest.mark.parametrize(("template", "where", "tool", "text"), DENIED)
def test_a_spelling_origin_main_allowed_is_denied(
    rig: SimpleNamespace, template: str, where: str, tool: str, text: str
) -> None:
    reason = assert_denied(run_gate(shell(_fmt(rig, template), _cwd(rig, where), tool), rig.repos))
    assert text in reason, reason


@pytest.mark.parametrize(("template", "where", "tool"), ALREADY_DENIED)
def test_the_plain_spelling_is_still_denied(
    rig: SimpleNamespace, template: str, where: str, tool: str
) -> None:
    assert_denied(run_gate(shell(_fmt(rig, template), _cwd(rig, where), tool), rig.repos))


@pytest.mark.parametrize(("template", "where", "tool"), ALLOWED)
def test_a_harmless_spelling_is_allowed(
    rig: SimpleNamespace, template: str, where: str, tool: str
) -> None:
    command = _fmt(rig, template)
    assert run_gate(shell(command, _cwd(rig, where), tool), rig.repos) is None, command


def _git(
    repo: Path, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=False
    )


def test_real_git_applies_the_spellings_these_rows_close(tmp_path: Path) -> None:
    """Ground truth for #8240 items 47 and 48: git really honours these, so a deny is not a false one."""
    repo = tmp_path / "g"
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    env = {
        **os.environ,
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": _HOOKS,
        "GIT_CONFIG_VALUE_0": "/nope",
    }
    assert _git(repo, "config", _HOOKS, env=env).stdout.strip() == "/nope"
    params = {**os.environ, "GIT_CONFIG_PARAMETERS": f"'{_HOOKS}=/nope'"}
    assert _git(repo, "config", _HOOKS, env=params).stdout.strip() == "/nope"
    # A rename makes a harmless key a disarming one; a removal drops the key with its section.
    assert _git(repo, "config", "x.hooksPath", "/nope").returncode == 0
    assert _git(repo, "config", "--rename-section", "x", "core").returncode == 0
    assert _git(repo, "config", _HOOKS).stdout.strip() == "/nope"
    assert _git(repo, "config", "--remove-section", "core").returncode == 0
    assert _git(repo, "config", _HOOKS).returncode == 1
