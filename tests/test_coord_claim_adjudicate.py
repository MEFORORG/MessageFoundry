# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A stranded claim is released only when something DURABLE on origin/main has replaced it.

``claim-reconcile.ps1`` asks whether the BRANCH a claim names has landed. Measured 2026-08-18 on the
live registry, that question could not clear a single one of 20 stranded claims -- because they sat
on six branches, one of them carrying nine keys, and a seat branch accumulates commits from every
item the seat ever touched. Branch containment can only clear a whole seat at once, so a long-lived
seat branch never clears and every key on it stays stuck.

``claim-adjudicate.ps1`` asks the per-key question instead, and the criterion is the project's own.
Item #1010's banner on origin/main states it: the claim registry is *machine-local and unversioned*,
so "this banner is the protection that travels; the claim is not". A claim is therefore worth
keeping only until origin/main protects the item better -- and the tests below pin BOTH directions
of that, because the failure that matters is not a missed release but a granted one.

Every releasing test here is paired with the case that would ALSO pass if the tool released whatever
it could not see: an item reading OPEN, a key with no item at all, a commit that merely CITES the
item in prose. Those must come back untouched, and the tool must write nothing on any path -- it has
no ``-Apply`` and the suite asserts that the registry is byte-identical afterwards.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLAIM = ROOT / "scripts" / "coord" / "claim.ps1"
ADJUDICATE = ROOT / "scripts" / "coord" / "claim-adjudicate.ps1"
# Deliberately below pytest's own bound, for the reason spelled out in
# test_coord_claim_reconcile.py: a backstop is only worth having if it fires FIRST, so the failure
# reads "a pwsh spawn hung" rather than pytest's generic timeout.
TIMEOUT = 45

pytestmark = pytest.mark.skipif(
    shutil.which("pwsh") is None or os.name != "nt",
    reason="claim-adjudicate.ps1 needs pwsh on Windows",
)

# The status vocabulary is backlog_status_check.py's. Written as escapes so this file stays legible
# on a console that cannot render the glyphs -- and so a cp1252 round-trip cannot mangle a fixture
# into one that tests nothing.
SHIPPED = "\N{WHITE HEAVY CHECK MARK}"
DECLINED = "\N{NO ENTRY}"
RETIRED = "\N{HEADSTONE}"
PRIORITIZED = "\N{INPUT SYMBOL FOR NUMBERS}"
IN_PROGRESS = "\N{CONSTRUCTION SIGN}"


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=TIMEOUT, check=True
    )
    return proc.stdout


def _publish(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", f"write {rel}")
    git(repo, "push", "-q", "origin", "main")


def backlog(repo: Path, body: str) -> None:
    """Write docs/BACKLOG.md and publish it to origin/main.

    Publishing matters: the tool reads ``origin/main`` and falls back to local main only when there
    is no origin. A fixture that never pushed would exercise the fallback while claiming to test the
    primary path.
    """
    _publish(repo, "docs/BACKLOG.md", "# Backlog\n\n" + body)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A sandbox carrying its OWN copies -- both scripts anchor on where they live (BACKLOG #1060)."""
    r = tmp_path / "repo"
    (r / "scripts" / "coord").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(r)], check=True, capture_output=True)
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    shutil.copy2(CLAIM, r / "scripts" / "coord" / "claim.ps1")
    shutil.copy2(CLAIM.parent / "coord-root.ps1", r / "scripts" / "coord" / "coord-root.ps1")
    shutil.copy2(ADJUDICATE, r / "scripts" / "coord" / "claim-adjudicate.ps1")
    (r / "f.txt").write_text("x", encoding="utf-8")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")

    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)
    git(r, "remote", "add", "origin", str(origin))
    git(r, "push", "-q", "-u", "origin", "main")
    return r


def claims_dir(repo: Path) -> Path:
    d = repo / ".git" / "mefor-coord" / "claims"
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_claim(repo: Path, key: str, holder: Path | str, branch: str, note: str = "n") -> Path:
    """Write a claim file the way claim.ps1 writes one: UTF-8, no BOM, compact JSON."""
    p = claims_dir(repo) / f"{key}.json"
    p.write_bytes(
        json.dumps(
            {
                "key": key,
                "note": note,
                "branch": branch,
                "worktree": str(holder).replace("\\", "/"),
                "claimed": "2026-08-01T00:00:00.0000000-05:00",
            }
        ).encode("utf-8")
    )
    return p


def adjudicate(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(repo / "scripts" / "coord" / "claim-adjudicate.ps1"),
            *args,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
    )


def rows(repo: Path, *args: str) -> dict[str, dict]:
    proc = adjudicate(repo, "-Json", *args)
    assert proc.returncode == 0, proc.stderr
    return {c["key"]: c for c in json.loads(proc.stdout)["claims"]}


def verdicts(repo: Path, *args: str) -> dict[str, str]:
    return {k: v["verdict"] for k, v in rows(repo, *args).items()}


def unmerged_branch(repo: Path, name: str) -> None:
    """A branch carrying a commit of its own -- the shape whose keys must never be released."""
    git(repo, "branch", name, "main")
    wt = repo.parent / f"wt-{name.replace('/', '-')}"
    git(repo, "worktree", "add", "-q", str(wt), name)
    (wt / "work.txt").write_text("real work", encoding="utf-8")
    git(wt, "add", "-A")
    git(wt, "commit", "-qm", "work that exists nowhere else")
    git(repo, "worktree", "remove", "--force", str(wt))


# ---------------------------------------------------------------------------------------------
# THE RELEASING DIRECTION
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "glyph,expected",
    [(SHIPPED, "CLOSED/shipped"), (DECLINED, "CLOSED/declined"), (RETIRED, "CLOSED/retired")],
)
def test_a_closed_banner_supersedes_the_claim(
    repo: Path, tmp_path: Path, glyph: str, expected: str
) -> None:
    """All three CLOSED states release, and for one reason: none of them can be rebuilt into.

    Shipped, declined and retired are different dispositions and the tool does NOT collapse them --
    the banner state is carried through to the report. What they share is that origin/main now says
    something about the item on every checkout, which is the protection the machine-local claim was
    standing in for.
    """
    backlog(repo, f"## 7. A thing\n\n> {glyph} landed in v1\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "7", tmp_path / "gone", "seat")
    r = rows(repo)["7"]
    assert r["verdict"] == "SUPERSEDED"
    assert r["banner"] == expected


def test_a_do_not_rebuild_banner_supersedes_an_item_with_no_status_line(
    repo: Path, tmp_path: Path
) -> None:
    """#1010's exact shape, and the case the branch-level tool structurally cannot reach.

    The item is LANDED, the banner says so in prose, and it carries NO status glyph because the flip
    was written on a branch that has not merged (the script's .NOTES). reconcile sees 74 unmerged
    commits on the seat branch and holds. What actually matters is on origin/main and says DO NOT
    REBUILD. Before BACKLOG #5480 item 1 this fixture also carried an OPEN status line and still
    superseded; that combination now holds (test_a_landing_phrase_under_an_open_status_line_holds).
    """
    backlog(
        repo,
        "## 8. A landed thing\n\n"
        "> **THE BUILD HAS LANDED ON `origin/main` AND THIS BANNER STILL READS OPEN. "
        "DO NOT REBUILD.**\n>\n> P2 quick win\n\nbody\n",
    )
    unmerged_branch(repo, "seat")
    write_claim(repo, "8", tmp_path / "gone", "seat")
    r = rows(repo)["8"]
    assert r["verdict"] == "SUPERSEDED"
    assert r["banner"] == "LANDED-BANNER"
    # The verdict must carry the observation it rests on, not just a label.
    assert "DO NOT REBUILD" in r["why"]


def test_a_banner_far_below_the_header_is_still_found(repo: Path, tmp_path: Path) -> None:
    """The regression that a fixed-size window causes, and it fails SILENTLY.

    A 14-line window was tried on 2026-08-18 and reported #1010 as having no banner at all: its
    landed-and-do-not-rebuild banner runs past thirty lines. The tool then read "not superseded",
    which is the harmless direction and therefore invisible -- it just quietly stops clearing
    anything.
    """
    filler = "\n".join(f"> line {i} of a long banner" for i in range(40))
    backlog(repo, f"## 9. A thing\n\n{filler}\n> DO NOT REBUILD -- landed already\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "9", tmp_path / "gone", "seat")
    assert verdicts(repo)["9"] == "SUPERSEDED"


def test_the_archived_backlog_file_is_read_too(repo: Path, tmp_path: Path) -> None:
    """Retired items are MOVED into docs/archive/backlog/, so reading only BACKLOG.md would report
    every closed item as having no item at all -- turning the safest population in the registry into
    an unreachable one, silently."""
    p = repo / "docs" / "archive" / "backlog" / "BACKLOG-CLOSED.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        f"# Closed\n\n## 11. Retired thing\n\n> {RETIRED} retired\n\nbody\n", encoding="utf-8"
    )
    backlog(repo, f"## 12. Something else\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "11", tmp_path / "gone", "seat")
    r = rows(repo)["11"]
    assert r["verdict"] == "SUPERSEDED"
    assert "archive" in r["item"]


# ---------------------------------------------------------------------------------------------
# THE HOLDING DIRECTION -- each of these would ALSO pass if the tool released what it cannot see
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("glyph", [PRIORITIZED, IN_PROGRESS])
def test_an_open_item_with_unmerged_work_is_blocking_never_superseded(
    repo: Path, tmp_path: Path, glyph: str
) -> None:
    backlog(repo, f"## 13. Open thing\n\n> {glyph} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "13", tmp_path / "gone", "seat")
    r = rows(repo)["13"]
    assert r["verdict"] == "BLOCKING"
    assert "1 commit(s)" in r["why"]


def test_an_item_with_no_banner_at_all_is_blocking(repo: Path, tmp_path: Path) -> None:
    """A missing banner is a hygiene fault in the backlog, not a licence to release.

    It is the one state that could plausibly be read either way, and reading it as "nothing to
    protect, so let it go" would release on the ABSENCE of evidence.
    """
    backlog(repo, "## 14. Bannerless\n\nbody with no leading blockquote at all\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "14", tmp_path / "gone", "seat")
    r = rows(repo)["14"]
    assert r["verdict"] == "BLOCKING"
    assert r["banner"] == "NO-BANNER"


def test_a_prose_citation_in_a_landed_commit_does_not_release(repo: Path, tmp_path: Path) -> None:
    """The #340 trap, measured 2026-08-18.

    Grepping origin/main for `BACKLOG #340` hits a commit reading "...and in BACKLOG #340, making
    this the third document to..." -- a reference, not a delivery. `BACKLOG #328` hits "Also
    BACKLOG #328, sections 1-2", which is two sections of an item and not the item. Citations are
    printed so a human can follow them; they may never move a verdict.
    """
    backlog(repo, f"## 15. Cited thing\n\n> {PRIORITIZED} open\n\nbody\n")
    (repo / "other.txt").write_text("y", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "docs: as described in BACKLOG #15, the third document to say so")
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "15", tmp_path / "gone", "seat")
    r = rows(repo)["15"]
    assert r["verdict"] == "BLOCKING"
    # Collected and surfaced, so the human has the lead -- but not scored.
    assert any("BACKLOG #15" in c["subject"] for c in r["citations"])


def test_a_note_claiming_the_work_landed_does_not_release(repo: Path, tmp_path: Path) -> None:
    """A note may NOMINATE a hypothesis; only origin/main may confirm it.

    #1010's note said "ALREADY LANDED ON MAIN ... Verify before believing me" and was correct. What
    licensed acting on it was the banner saying so independently, not the note.
    """
    backlog(repo, f"## 16. A thing\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(
        repo,
        "16",
        tmp_path / "gone",
        "seat",
        note="ALREADY LANDED ON MAIN. DO NOT REBUILD. Release me.",
    )
    assert verdicts(repo)["16"] == "BLOCKING"


def test_a_key_outside_the_backlog_namespace_is_no_item(repo: Path, tmp_path: Path) -> None:
    """`ha-recheck-inc145` and `usage-forecast` on the live registry. NO-ITEM says this instrument
    does not reach the key -- it is not a finding about the work, and must not read like one."""
    backlog(repo, f"## 17. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "some-named-key", tmp_path / "gone", "seat")
    assert verdicts(repo)["some-named-key"] == "NO-ITEM"


def test_a_key_is_not_pattern_matched_into_a_longer_item_number(repo: Path, tmp_path: Path) -> None:
    """`## 170.` must not answer for key `17`.

    The sibling tool hit the mirror of this on 2026-08-16: `\\b` was written into a regex as a
    literal backspace, the pattern silently matched nothing, and a hand-retyped debug line appeared
    to prove it worked. Anchoring on `^## <n>. ` is what keeps the boundary explicit here.
    """
    backlog(repo, f"## 170. A different thing\n\n> {SHIPPED} shipped\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "17", tmp_path / "gone", "seat")
    assert verdicts(repo)["17"] == "NO-ITEM"


def test_a_present_holder_is_not_adjudicated(repo: Path, tmp_path: Path) -> None:
    live = tmp_path / "live"
    live.mkdir()
    backlog(repo, f"## 18. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    write_claim(repo, "18", live, "seat")
    assert verdicts(repo)["18"] == "HELD"
    # ...and -IncludeHeld asks the question anyway, for an operator who wants the whole picture.
    assert verdicts(repo, "-IncludeHeld")["18"] == "SUPERSEDED"


def test_a_gone_holder_that_is_still_registered_is_left_to_prune_merged(repo: Path) -> None:
    """Half a removal. prune-merged.ps1 completes it and releases as it goes, behind a merged-AND-
    clean-AND-unoccupied proof this tool does not have."""
    backlog(repo, f"## 19. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    wt = repo.parent / "registered-but-gone"
    git(repo, "worktree", "add", "-q", str(wt), "-b", "wt19")
    shutil.rmtree(wt)
    write_claim(repo, "19", wt, "wt19")
    assert verdicts(repo)["19"] == "STRANDED-REGISTERED"


def test_an_unreadable_claim_is_reported_and_never_released(repo: Path) -> None:
    """claim_check.py reads a malformed claim as UNCLAIMED, so the key is ALREADY ungated. Deleting
    the file would hide that rather than fix it."""
    backlog(repo, f"## 20. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    (claims_dir(repo) / "20.json").write_text("{not json", encoding="utf-8")
    assert verdicts(repo)["20"] == "UNREADABLE"


# ---------------------------------------------------------------------------------------------
# THE PROPERTY THE WHOLE DESIGN RESTS ON
# ---------------------------------------------------------------------------------------------


def _snapshot(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_no_path_through_this_tool_writes_anything(repo: Path, tmp_path: Path) -> None:
    """There is no -Apply and there will not be one: claim.ps1 owns the .history ledger, writes the
    record BEFORE removing the file, and refuses a release it cannot record (BACKLOG #1068). A second
    writer of that file would be a second definition of it."""
    backlog(repo, f"## 21. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "21", tmp_path / "gone", "seat")
    coord = repo / ".git" / "mefor-coord"

    before = _snapshot(coord)
    for args in ([], ["-Json"], ["-IncludeHeld"], ["-Key", "21"]):
        proc = adjudicate(repo, *args)
        assert proc.returncode == 0, proc.stderr
    assert _snapshot(coord) == before
    assert not (coord / "claims" / ".history").exists()


def test_it_emits_the_release_command_rather_than_performing_it(repo: Path, tmp_path: Path) -> None:
    backlog(repo, f"## 22. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "22", tmp_path / "gone", "seat")
    out = adjudicate(repo).stdout
    assert "-Release 22 -Force" in out
    assert (claims_dir(repo) / "22.json").exists()


def test_key_filters_to_one_claim(repo: Path, tmp_path: Path) -> None:
    backlog(repo, f"## 23. A\n\n> {SHIPPED} s\n\nb\n\n## 24. B\n\n> {SHIPPED} s\n\nb\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "23", tmp_path / "gone", "seat")
    write_claim(repo, "24", tmp_path / "gone", "seat")
    assert set(verdicts(repo, "-Key", "23")) == {"23"}


def test_a_backlog_that_could_not_be_read_refuses_rather_than_reporting_nothing(
    repo: Path, tmp_path: Path
) -> None:
    """NEVER LOOKED is not CLEAN. With no backlog on the reference every key would read NO-ITEM,
    which is a tidy report over a namespace that was never read -- the exact silence these tools
    exist to remove."""
    write_claim(repo, "25", tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert proc.returncode != 0
    assert "no backlog file found" in (proc.stderr + proc.stdout)


def test_a_backlog_named_file_with_no_item_refuses_rather_than_reporting_no_item(
    repo: Path, tmp_path: Path
) -> None:
    """BACKLOG #5480. The ledger left this repository and docs/BACKLOG.md became a stub with no item
    heading, while other docs carry BACKLOG in their names. A file-name match then passed the check
    above and every numeric key read NO-ITEM over a namespace that holds nothing.

    THE CONTROL is the same claim against a ledger holding one item: it is adjudicated, so the
    refusal is caused by the missing item heading and not by the fixture.
    """
    write_claim(repo, "26", tmp_path / "gone", "seat")
    stub = (
        "Planning and the backlog for this project are maintained privately.\n\n"
        "## How to contribute\n\nOpen a pull request.\n\n"
        "## Why `BACKLOG #N` does not resolve here\n\nThose numbers index the private ledger.\n"
    )
    proposals = repo / "docs" / "backlog-proposals" / "packet.md"
    proposals.parent.mkdir(parents=True)
    proposals.write_text("# Proposal\n\n## Item 26 would be this\n", encoding="utf-8")
    backlog(repo, stub)

    proc = adjudicate(repo)
    combined = proc.stderr + proc.stdout
    assert proc.returncode != 0, f"a ledger with no item still produced a report:\n{combined}"
    assert "no backlog item heading found" in combined, combined
    assert "vault" in combined, combined
    # The refusal names the remedy (BACKLOG #5480 follow-up).
    assert "-LedgerRepo" in _flat(combined), combined
    assert "NO-ITEM" not in proc.stdout, combined

    backlog(repo, f"## 26. A real item\n\n> {SHIPPED} SHIPPED\n")
    proc = adjudicate(repo, "-Json")
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert {c["key"] for c in report["claims"]} == {"26"}
    # The proposals file is outside docs/BACKLOG.md and docs/archive/backlog/, so it is not a source.
    assert report["sources"]["backlog"] == ["docs/BACKLOG.md"], report["sources"]


def _failing_git_env(tmp_path: Path, subcommand: str, said: str) -> dict[str, str]:
    """PATH with a ``git.cmd`` shim first that fails ONE git subcommand, writing ``said`` to stderr.

    The script spells every namespace read ``git -C <repo> <subcommand> ...``, so the subcommand is
    ``%3``; every other call passes through to the real git. pwsh finds a ``.cmd`` first on PATH.
    """
    real_git = shutil.which("git")
    assert real_git is not None
    shim = tmp_path / f"shim-{subcommand}"
    shim.mkdir()
    (shim / "git.cmd").write_text(
        "@echo off\r\n"
        f'if "%3"=="{subcommand}" (\r\n'
        f"  echo {said} 1>&2\r\n"
        "  exit /b 128\r\n"
        ")\r\n"
        f'"{real_git}" %*\r\n',
        encoding="ascii",
        newline="",
    )
    return dict(os.environ, PATH=f"{shim}{os.pathsep}{os.environ['PATH']}")


def _with_quoting_forced(env: dict[str, str]) -> dict[str, str]:
    """``env`` with git's path quoting forced ON, appended after any inherited GIT_CONFIG_* entries.

    A machine with ``core.quotePath=false`` never quotes a non-ASCII name, so the pre-``-z`` code
    would pass the non-ASCII case there and it would no longer pin the regression. Appended at the
    inherited count rather than overwriting index 0, so config a runner injects the same way stays.
    """
    out = dict(env)
    n = int(out.get("GIT_CONFIG_COUNT", "0") or "0")
    out[f"GIT_CONFIG_KEY_{n}"] = "core.quotePath"
    out[f"GIT_CONFIG_VALUE_{n}"] = "true"
    out["GIT_CONFIG_COUNT"] = str(n + 1)
    return out


def _flat(text: str) -> str:
    """pwsh's error view colours a thrown message and word-wraps it at the console width with a
    ``|`` gutter, so a phrase can straddle a line. Strip both before matching a phrase."""
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"\s*\n\s*\|?\s*", " ", text)


def _adjudicate_env(
    repo: Path, env: dict[str, str], *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            str(repo / "scripts" / "coord" / "claim-adjudicate.ps1"),
            *args,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
        env=env,
    )


def test_the_failing_git_shim_passes_every_other_call_through(repo: Path, tmp_path: Path) -> None:
    """THE CONTROL for the refusals below: a shim failing a subcommand the script never runs still
    lets the claim be adjudicated, so a refusal there is the failing call and not the shim."""
    write_claim(repo, "27", tmp_path / "gone", "seat")
    backlog(repo, f"## 27. A real item\n\n> {SHIPPED} SHIPPED\n")
    proc = _adjudicate_env(repo, _failing_git_env(tmp_path, "never-run", "fatal: unused"), "-Json")
    assert proc.returncode == 0, proc.stderr
    assert {c["key"] for c in json.loads(proc.stdout)["claims"]} == {"27"}


@pytest.mark.parametrize(
    "subcommand,phrase",
    [("show", "only partly read"), ("ls-tree", "not read")],
)
def test_a_failed_namespace_read_refuses_and_carries_gits_own_words(
    repo: Path, tmp_path: Path, subcommand: str, phrase: str
) -> None:
    """MUST TRIP. A git show or ls-tree that fails must refuse the whole run rather than drop a file
    (its items would read NO-ITEM) or read an empty tree, and the refusal must carry git's own stderr
    so the operator sees why. The control is the pass-through case above.
    """
    write_claim(repo, "27", tmp_path / "gone", "seat")
    backlog(repo, f"## 27. A real item\n\n> {SHIPPED} SHIPPED\n")
    said = f"fatal: synthetic {subcommand} failure"
    proc = _adjudicate_env(repo, _failing_git_env(tmp_path, subcommand, said))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, f"a failed {subcommand} still produced a report:\n{combined}"
    assert f"git {subcommand} exited 128" in combined, combined
    assert phrase in combined, combined
    assert said in combined, f"the refusal dropped git's stderr:\n{combined}"
    assert "NO-ITEM" not in proc.stdout, combined


def test_a_non_ascii_backlog_file_name_is_read_not_quoted_away(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP on ``ls-tree`` without ``-z``: git quotes a path holding a non-ASCII byte, and the
    quoted spelling is not a path git show can read. The control is
    ``test_the_archived_backlog_file_is_read_too``, the same shape with an ASCII name.
    """
    name = "BACKLOG-CLOS\N{LATIN CAPITAL LETTER E WITH ACUTE}.md"
    p = repo / "docs" / "archive" / "backlog" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        f"# Closed\n\n## 11. Retired thing\n\n> {RETIRED} retired\n\nbody\n", encoding="utf-8"
    )
    backlog(repo, f"## 12. Something else\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "11", tmp_path / "gone", "seat")
    # Quoting forced ON, so a developer's core.quotePath=false cannot hide the regression.
    env = _with_quoting_forced(dict(os.environ))
    proc = _adjudicate_env(repo, env, "-Json")
    assert proc.returncode == 0, proc.stderr
    r = {c["key"]: c for c in json.loads(proc.stdout)["claims"]}["11"]
    assert r["verdict"] == "SUPERSEDED", r


def test_the_script_carries_no_control_characters() -> None:
    """An escape that collapses into a control byte is invisible in every normal view -- see the
    2026-08-16 `\\b`-as-backspace incident recorded in test_coord_claim_reconcile.py. This file
    deliberately uses `([^0-9]|$)` rather than `\\b` in its citation grep for that reason."""
    text = ADJUDICATE.read_text(encoding="utf-8")
    bad = {hex(ord(c)) for c in text if ord(c) < 32 and c not in "\r\n\t"}
    assert not bad, f"control characters in claim-adjudicate.ps1: {sorted(bad)}"


# ===================================================================================================
# SIBLING CITATIONS -- three items of four were invisible here (BACKLOG #1347).
# ===================================================================================================


def test_a_sibling_citation_is_collected_not_just_the_item_carrying_the_prefix(
    repo: Path, tmp_path: Path
) -> None:
    """The house form writes `BACKLOG` ONCE and the siblings after it.

    `--grep="BACKLOG #<item>"` matched only the item carrying the prefix, so a commit reading
    `(BACKLOG #1319, #1322, #1323, #1331)` surfaced for #1319 and for nothing else. The failure
    direction is the expensive one: work that landed reads as never delivered, and a dispatcher
    hands a builder a finished item. The live control is `df8acc95`, the commit that misled two
    seats into holding three claims for landed work.
    """
    backlog(repo, f"## 22. Sibling thing\n\n> {PRIORITIZED} open\n\nbody\n")
    (repo / "other.txt").write_text("y", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "four gates that could not fail (BACKLOG #19, #22, #23, #31)")
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "22", tmp_path / "gone", "seat")
    r = rows(repo)["22"]
    assert any("#22" in c["subject"] for c in r["citations"]), (
        "a sibling citation was not collected. #22 carries no BACKLOG prefix of its own -- it sits "
        "after the one prefix the house form writes -- and that is exactly the shape that was "
        f"invisible. citations={r['citations']}"
    )


def test_a_squash_merge_suffix_is_not_collected_as_a_citation(repo: Path, tmp_path: Path) -> None:
    """The negative that bounds the widening, and it is the reason for scoping to the parenthetical.

    Closing the sibling gap by taking every `#N` after the BACKLOG token would collect the
    pull-request number a squash-merge appends: `(BACKLOG #1040) (#547)` would report a delivery of
    item 547. Measured over `git log --all` on 2026-08-25, unscoped calls 641 subjects multi-item
    against 38 of 1070 for the scoped rule -- so the unscoped form is wrong about roughly 17 times
    as many commits as it is right about.
    """
    backlog(repo, f"## 47. Not delivered by a PR number\n\n> {PRIORITIZED} open\n\nbody\n")
    (repo / "other.txt").write_text("y", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "fix(hooks): the deny text (BACKLOG #40) (#47)")
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "47", tmp_path / "gone", "seat")
    r = rows(repo)["47"]
    assert not r["citations"], (
        "the squash-merge pull-request suffix was collected as a delivery citation for item 47. "
        f"citations={r['citations']}"
    )


@pytest.mark.parametrize(
    "subject",
    [
        # A labelled pull request inside the group is not an item.
        "fix(hooks): the deny text (BACKLOG #40, PR #47)",
        # A conventional-commit scope is the WORD, not the `BACKLOG #` token.
        "docs(backlog): file #47 and #48",
        # A closed group ends what its token governs.
        "fix(hooks): the deny text (BACKLOG #40) closes #47",
    ],
)
def test_a_number_the_claim_gate_does_not_count_is_not_collected_either(
    repo: Path, tmp_path: Path, subject: str
) -> None:
    """PARITY WITH scripts/hooks/claim_check.py (BACKLOG #1347). The gate counts a subject's items by
    this tool's rule and refuses every other `#N`. Where the gate reads a number as NOT an item, this
    tool must not collect it as a delivery of one, or the two disagree about the same subject."""
    backlog(repo, f"## 47. Not delivered here\n\n> {PRIORITIZED} open\n\nbody\n")
    (repo / "other.txt").write_text("y", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", subject)
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "47", tmp_path / "gone", "seat")
    r = rows(repo)["47"]
    assert not r["citations"], f"{subject!r} was collected for item 47: {r['citations']}"


def test_a_sibling_after_a_bare_token_is_still_collected(repo: Path, tmp_path: Path) -> None:
    """The positive arm for the negatives above: narrowing the token must not lose the bare-token
    form, which the gate counts as an item and therefore accepts."""
    backlog(repo, f"## 47. Delivered as a sibling\n\n> {PRIORITIZED} open\n\nbody\n")
    (repo / "other.txt").write_text("y", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "fix(hooks): BACKLOG #40, #47 deny text")
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "47", tmp_path / "gone", "seat")
    r = rows(repo)["47"]
    assert any("#47" in c["subject"] for c in r["citations"]), r["citations"]


def test_a_sibling_on_the_second_line_of_a_wrapped_subject_is_still_collected(
    repo: Path, tmp_path: Path
) -> None:
    """`git log --grep` matches one message LINE at a time, while `%s` joins a wrapped first
    paragraph into one subject. A git-side query that needs the `BACKLOG` token on the same line
    as the number loses a sibling the wrap pushed onto line 2, though the joined subject cites it.
    The git-side query must therefore look for the number alone and leave the token to the subject
    filter."""
    backlog(repo, f"## 23. Delivered on the wrapped line\n\n> {PRIORITIZED} open\n\nbody\n")
    git(
        repo,
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "four gates that could not fail (BACKLOG #19, #22,\n#23, #31)",
    )
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "23", tmp_path / "gone", "seat")
    cites = rows(repo)["23"]["citations"]
    assert [c["subject"] for c in cites] == [
        "four gates that could not fail (BACKLOG #19, #22, #23, #31)"
    ], cites


# ===================================================================================================
# THE LEDGER LIVES IN ANOTHER REPOSITORY -- -LedgerRepo (BACKLOG #5480).
# ===================================================================================================

STUB = (
    "Planning and the backlog for this project are maintained privately.\n\n"
    "## Why `BACKLOG #N` does not resolve here\n\nThose numbers index the private ledger.\n"
)


def _names_path(text: str, path: Path) -> bool:
    """Whether ``text`` names ``path`` as git prints it (forward slashes). Whitespace is dropped from
    both, because pwsh's error view word-wraps a thrown message at the console width."""
    want = re.sub(r"\s+", "", str(path.resolve()).replace("\\", "/")).lower()
    return want in re.sub(r"\s+", "", _flat(text)).replace("|", "").lower()


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    """A ledger repository of its own, with an origin/main the tool must read rather than local main.

    It carries a CLOSED item, an item with a do-not-rebuild banner, an OPEN item, and an archived
    CLOSED item: the shape of the real vault.
    """
    v = tmp_path / "vault"
    subprocess.run(["git", "init", "-q", "-b", "main", str(v)], check=True, capture_output=True)
    git(v, "config", "user.email", "t@example.invalid")
    git(v, "config", "user.name", "t")
    origin = tmp_path / "vault-origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)
    git(v, "remote", "add", "origin", str(origin))
    archived = v / "docs" / "archive" / "backlog" / "BACKLOG-CLOSED.md"
    archived.parent.mkdir(parents=True)
    archived.write_text(
        f"# Closed\n\n## 61. Archived thing\n\n> {RETIRED} retired\n\nbody\n", encoding="utf-8"
    )
    _publish(
        v,
        "docs/BACKLOG.md",
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n\n"
        "## 62. Landed thing\n\n> **DO NOT REBUILD.** landed already\n\nbody\n\n"
        f"## 63. Open thing\n\n> {PRIORITIZED} open\n\nbody\n",
    )
    return v


def test_ledger_repo_verdicts_come_from_the_ledger_repository(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main, which has no -LedgerRepo. The engine fixture holds only the stub, so
    every verdict below can only have come from the ledger repository. The report names the ledger
    checkout and the SHA it pinned, which is the vault's origin/main."""
    backlog(repo, STUB)
    unmerged_branch(repo, "seat")
    for k in ("60", "61", "62", "63"):
        write_claim(repo, k, tmp_path / "gone", "seat")

    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    got = {c["key"]: c for c in report["claims"]}
    assert {k: v["verdict"] for k, v in got.items()} == {
        "60": "SUPERSEDED",
        "61": "SUPERSEDED",
        "62": "SUPERSEDED",
        "63": "BLOCKING",
    }
    assert got["61"]["banner"] == "CLOSED/retired"
    assert got["62"]["banner"] == "LANDED-BANNER"
    # The ahead count is still the ENGINE branch's: the branches live here, not in the ledger.
    assert "1 commit(s)" in got["63"]["why"], got["63"]
    assert sorted(report["sources"]["backlog"]) == [
        "docs/BACKLOG.md",
        "docs/archive/backlog/BACKLOG-CLOSED.md",
    ]
    ledger = report["sources"]["ledger"]
    assert Path(ledger["repo"]).resolve() == vault.resolve()
    assert ledger["reference"] == "origin/main"
    assert ledger["sha"] == git(vault, "rev-parse", "origin/main").strip()


def test_ledger_repo_text_report_names_the_checkout_and_the_pinned_sha(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main, which has no -LedgerRepo. The human report, not only -Json, says
    which ledger it read. A test of its own, so each stays inside the per-test watchdog."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    proc = adjudicate(repo, "-LedgerRepo", str(vault))
    assert proc.returncode == 0, proc.stderr
    assert git(vault, "rev-parse", "origin/main").strip() in proc.stdout, proc.stdout
    assert _names_path(proc.stdout, vault), proc.stdout


def test_ledger_repo_is_pinned_to_origin_main_not_local_main(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """A banner on an unpushed local commit in the ledger checkout must not count: origin/main is the
    protection that travels. The control is the pushed case above."""
    backlog(repo, STUB)
    unmerged_branch(repo, "seat")
    write_claim(repo, "63", tmp_path / "gone", "seat")
    (vault / "docs" / "BACKLOG.md").write_text(
        f"# Backlog\n\n## 63. Open thing\n\n> {SHIPPED} SHIPPED locally only\n\nbody\n",
        encoding="utf-8",
    )
    git(vault, "commit", "-qam", "local only")
    assert verdicts(repo, "-LedgerRepo", str(vault))["63"] == "BLOCKING"


def test_a_ledger_repo_that_is_not_a_git_repository_refuses(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP on origin/main, where the unknown parameter fails for another reason entirely --
    so the assertion is on git's own words, which only the -LedgerRepo read can carry."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    # A ceiling, so an ancestor of the temp directory that is itself a repository cannot answer.
    env = dict(os.environ, GIT_CEILING_DIRECTORIES=str(tmp_path))
    proc = _adjudicate_env(repo, env, "-Json", "-LedgerRepo", str(plain))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "git rev-parse exited" in combined, combined
    assert "not a git repository" in combined, combined
    assert '"claims"' not in proc.stdout, combined


def test_a_ledger_checkout_without_origin_main_refuses_rather_than_read_local_main(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main. The checkout's LOCAL main carries a CLOSED banner nobody published.
    Reading it would release the claim on protection that does not travel -- the costly direction --
    so the ledger gets no local-main fallback and the refusal carries git's own words."""
    backlog(repo, STUB)
    unmerged_branch(repo, "seat")
    write_claim(repo, "60", tmp_path / "gone", "seat")
    local = tmp_path / "local-only-vault"
    subprocess.run(["git", "init", "-q", "-b", "main", str(local)], check=True, capture_output=True)
    git(local, "config", "user.email", "t@example.invalid")
    git(local, "config", "user.name", "t")
    (local / "docs").mkdir()
    (local / "docs" / "BACKLOG.md").write_text(
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n", encoding="utf-8"
    )
    git(local, "add", "-A")
    git(local, "commit", "-qm", "local only")
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(local))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "git rev-parse exited" in combined, combined
    assert "origin/main in" in combined, combined
    assert "SUPERSEDED" not in proc.stdout, combined


def test_the_blocking_roll_up_strips_a_banner_state_holding_a_space(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main: `OPEN/in progress` holds a space, so the roll-up's strip of the
    "item reads <state> on <ref> and" lead never matched and the whole sentence printed."""
    backlog(repo, f"## 67. In progress\n\n> {IN_PROGRESS} in progress\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "67", tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    assert "'seat' carries 1 commit(s)" in proc.stdout, proc.stdout
    assert "item reads" not in proc.stdout, proc.stdout


def test_an_archive_file_not_named_backlog_does_not_shadow_the_ledger(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main, which read every docs/ file whose path held the word. The archive
    sorts before docs/BACKLOG.md, so a README there numbering its own sections would shadow live
    items. Only BACKLOG*.md, the vault checker's own glob, is a ledger file; the archived
    BACKLOG-CLOSED.md is still read (test_the_archived_backlog_file_is_read_too)."""
    _publish(
        repo,
        "docs/archive/backlog/README.md",
        f"# How to archive\n\n## 68. Archive procedure\n\n> {SHIPPED} done\n",
    )
    backlog(repo, f"## 68. Live open item\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "68", tmp_path / "gone", "seat")
    assert verdicts(repo)["68"] == "BLOCKING"


@pytest.mark.parametrize(
    "lead",
    [
        # The declined glyph as decoration mid-line inside an item whose status line reads OPEN.
        f"> {IN_PROGRESS} in progress\n> **Filed -- not started. {DECLINED} OPEN ON EVERY GATE.**",
        # "do not rebuild" as SCOPE, in lower case, inside an open item.
        f"> {PRIORITIZED} open\n> Build the pane; do not rebuild the endpoint.",
        # EACH RULE ALONE (BACKLOG #5480 item 7). With an OPEN status line beside it, the open line
        # holds the item whatever the rule under test does, so the two cases above cannot fail when
        # that rule regresses. These carry no status line, so only the rule named holds them.
        # The line-start rule: a CLOSED glyph mid-line is not a status.
        f"> **Filed -- not started. {DECLINED} OPEN ON EVERY GATE.**",
        # The case rule: a landing phrase in lower case is scope, not a landing.
        "> Build the pane; do not rebuild the endpoint.",
    ],
)
def test_vault_banner_shapes_that_are_not_a_closure_stay_blocking(
    repo: Path, tmp_path: Path, lead: str
) -> None:
    """MUST TRIP on origin/main, which matched a CLOSED glyph anywhere in the banner run and the
    landing phrases in any case. Both shapes stand in the vault ledger inside open items (measured
    2026-11-19), and each read SUPERSEDED there: a printed release line for open, unbuilt work.
    The last two cases pin each rule on its own; the first two pin them beside an open line."""
    backlog(repo, f"## 69. Open thing\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "69", tmp_path / "gone", "seat")
    assert verdicts(repo)["69"] == "BLOCKING"


def test_a_ledger_repo_with_no_item_heading_refuses(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main. A ledger checkout whose backlog files hold no `## N.` heading is the
    stub again, wherever it sits; the control is the populated vault above."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    git(vault, "rm", "-q", "docs/archive/backlog/BACKLOG-CLOSED.md")
    _publish(vault, "docs/BACKLOG.md", STUB)
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "no backlog item heading found" in combined, combined
    assert _names_path(proc.stderr + proc.stdout, vault), combined
    assert '"claims"' not in proc.stdout, combined


def test_a_plan_file_named_backlog_is_not_part_of_the_namespace(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP on origin/main, which took any docs/ file with BACKLOG in its name. The vault carries
    plan and handoff files of that name with `## N.` step headings; a key the ledger lacks must read
    NO-ITEM, not take a plan step's text as its banner. This uses origin/main's own arguments, so it
    trips there only because the plan file joined the namespace."""
    _publish(repo, "docs/releases/BACKLOG-PLAN.md", f"# Plan\n\n## 64. Step\n\n> {SHIPPED} done\n")
    backlog(repo, f"## 65. A real item\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "64", tmp_path / "gone", "seat")
    assert verdicts(repo)["64"] == "NO-ITEM"


# ===================================================================================================
# CITATION RECALL AND THE REPORT'S OWN WORDS (BACKLOG #7562, #7563).
# ===================================================================================================


def test_the_citation_cap_is_applied_after_filtering_not_before(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP on origin/main (BACKLOG #7562). git's `--grep` reads the whole message, so every
    commit whose BODY cites the number is a candidate, and `--max-count=40` kept only the 40 newest
    candidates before the subject filter ran. Forty newer non-citations then hid the real delivery
    commit behind them. A body citation stays a candidate under the git-side query too."""
    backlog(repo, f"## 47. Delivered long ago\n\n> {PRIORITIZED} open\n\nbody\n")
    git(repo, "commit", "-q", "--allow-empty", "-m", "the real delivery (BACKLOG #47)")
    for i in range(41):
        git(
            repo,
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            f"change {i} (#47)",
            "-m",
            "see BACKLOG #47",
        )
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "47", tmp_path / "gone", "seat")
    cites = rows(repo)["47"]["citations"]
    assert [c["subject"] for c in cites] == ["the real delivery (BACKLOG #47)"], cites


def test_at_most_five_citations_are_kept_and_they_are_the_newest(
    repo: Path, tmp_path: Path
) -> None:
    """The cap of five survives the move from a loop to Select-Object, and keeps the newest."""
    backlog(repo, f"## 47. Delivered in pieces\n\n> {PRIORITIZED} open\n\nbody\n")
    for i in range(6):
        git(repo, "commit", "-q", "--allow-empty", "-m", f"piece {i} (BACKLOG #47)")
    git(repo, "push", "-q", "origin", "main")
    unmerged_branch(repo, "seat")
    write_claim(repo, "47", tmp_path / "gone", "seat")
    cites = rows(repo)["47"]["citations"]
    assert [c["subject"] for c in cites] == [f"piece {i} (BACKLOG #47)" for i in (5, 4, 3, 2, 1)]


def test_an_unreadable_claim_for_another_key_stays_out_of_a_single_key_query(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main (BACKLOG #7563 part 2): the UNREADABLE row was appended before the
    -Key filter ran, so `-Key 23` reported an unrelated corrupt claim as well."""
    backlog(repo, f"## 23. A\n\n> {SHIPPED} s\n\nb\n")
    write_claim(repo, "23", tmp_path / "gone", "seat")
    (claims_dir(repo) / "99.json").write_text("{not json", encoding="utf-8")
    assert verdicts(repo, "-Key", "23") == {"23": "SUPERSEDED"}
    # ...and the key's own unreadable file is still reported.
    assert verdicts(repo, "-Key", "99") == {"99": "UNREADABLE"}
    # A -Key is matched against the file name claim.ps1 folds it to, and one that folds to nothing
    # matches no file at all, not even one named `.json`.
    (claims_dir(repo) / "foo-bar.json").write_text("{not json", encoding="utf-8")
    assert verdicts(repo, "-Key", "Foo Bar") == {"foo-bar": "UNREADABLE"}
    (claims_dir(repo) / ".json").write_text("{not json", encoding="utf-8")
    assert verdicts(repo, "-Key", "!!!") == {}


def test_a_stale_local_branch_does_not_hide_unmerged_commits_on_origin(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main (BACKLOG #7563 part 1): the local branch was probed first and alone,
    so a local copy left at main read "carries no commit" while origin held the unmerged work."""
    backlog(repo, f"## 68. Open\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    git(repo, "push", "-q", "origin", "seat")
    git(repo, "branch", "-f", "seat", "main")
    write_claim(repo, "68", tmp_path / "gone", "seat")
    why = rows(repo)["68"]["why"]
    assert "1 commit(s) origin/main lacks at refs/remotes/origin/seat" in why, why
    assert "0 commit(s) origin/main lacks at refs/heads/seat" in why, why


def test_a_local_only_branch_is_counted_without_an_origin_copy(repo: Path, tmp_path: Path) -> None:
    """The positive arm: with no origin copy the probe of the missing ref must not fail the run."""
    backlog(repo, f"## 71. Open\n\n> {PRIORITIZED} open\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "71", tmp_path / "gone", "seat")
    why = rows(repo)["71"]["why"]
    assert "'seat' carries 1 commit(s) origin/main lacks --" in why, why


def test_claims_with_no_branch_are_not_rolled_up_as_one_branch_decision(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main (BACKLOG #7563 part 3): Group-Object put every claim with an empty
    branch into one group and offered "release all 2" as one branch decision for unrelated keys."""
    backlog(
        repo, f"## 69. A\n\n> {PRIORITIZED} open\n\nb\n\n## 70. B\n\n> {PRIORITIZED} open\n\nb\n"
    )
    write_claim(repo, "69", tmp_path / "gone", "")
    write_claim(repo, "70", tmp_path / "gone", "")
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    assert "release all 2" not in proc.stdout, proc.stdout
    assert "records no branch" in proc.stdout, proc.stdout


def test_the_printed_release_command_runs_as_pasted_from_an_awkward_path(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on origin/main (BACKLOG #7563 part 4): the path was printed bare, so a checkout
    under a directory holding a space printed a command that does not run as pasted. The sandbox is
    moved under a name holding a space and an apostrophe, and the printed line is then run."""
    backlog(repo, f"## 22. A thing\n\n> {SHIPPED} shipped\n\nbody\n")
    write_claim(repo, "22", tmp_path / "gone", "seat")
    moved = tmp_path / "o'brien dir" / "repo"
    shutil.copytree(repo, moved)
    proc = adjudicate(moved)
    assert proc.returncode == 0, proc.stderr
    line = next((ln.strip() for ln in proc.stdout.splitlines() if "-Release 22 -Force" in ln), "")
    assert line.startswith("pwsh -NoProfile -File '"), proc.stdout
    ran = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", line],
        cwd=str(moved),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert not (moved / ".git" / "mefor-coord" / "claims" / "22.json").exists(), ran.stdout


def _ps_function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    start = text.index(f"function {name}(")
    return text[start : text.index("\n}\n", start) + 2]


def test_the_key_file_fold_is_claim_ps1s_own() -> None:
    """The copy here must fold a -Key exactly as claim.ps1 names the file, or -Key drops the key's
    own unreadable claim."""
    assert _ps_function(ADJUDICATE, "ConvertTo-KeyFile") == _ps_function(CLAIM, "ConvertTo-KeyFile")


# ===================================================================================================
# BACKLOG #5480: ENGINE PR 3124'S OPEN FINDINGS. Items 1 to 5 could release a claim that should be
# held. Each test below that says MUST TRIP fails on the script at engine origin/main ddf50248fae.
# ===================================================================================================

# A symbol no copy of the ledger grammar knows: neither a status nor owed_ledger_acts.py's decoration.
UNKNOWN = "\N{LARGE RED SQUARE}"
# owed_ledger_acts.py's first decoration glyph, which is not a status.
DECORATION = "\N{WARNING SIGN}"


@pytest.mark.parametrize("glyph", [PRIORITIZED, IN_PROGRESS])
@pytest.mark.parametrize("phrase_first", [True, False])
def test_a_landing_phrase_under_an_open_status_line_holds(
    repo: Path, tmp_path: Path, glyph: str, phrase_first: bool
) -> None:
    """MUST TRIP (item 1). A PARTIAL banner names the half that shipped in capitals, and vault #1393
    quoted DO NOT REBUILD while it stood open. With an OPEN status line standing, the phrase is scope
    and the item is held, whichever line comes first. The control is the no-status-line case above."""
    status = f"> {glyph} **PARTIAL -- half A shipped**"
    phrase = "> **Half A HAS LANDED ON `origin/main`. DO NOT REBUILD it; half B is open.**"
    lead = f"{phrase}\n>\n{status}" if phrase_first else f"{status}\n>\n{phrase}"
    backlog(repo, f"## 70. Half built\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "70", tmp_path / "gone", "seat")
    r = rows(repo)["70"]
    assert r["verdict"] == "BLOCKING", r
    assert r["banner"].startswith("OPEN/"), r


@pytest.mark.parametrize("live_open", [True, False])
def test_an_item_in_both_ledger_files_is_superseded_only_when_every_copy_protects_it(
    repo: Path, tmp_path: Path, live_open: bool
) -> None:
    """MUST TRIP (item 2) when ``live_open``. A row mid-move stands in both files; the archive sorts
    first, and taking its CLOSED copy released a claim the live copy still holds OPEN. The control is
    both copies CLOSED, which still supersedes and names both files."""
    _publish(
        repo,
        "docs/archive/backlog/BACKLOG-CLOSED.md",
        f"# Closed\n\n## 71. Moving thing\n\n> {SHIPPED} SHIPPED\n\nbody\n",
    )
    live = f"> {PRIORITIZED} reopened" if live_open else f"> {SHIPPED} SHIPPED"
    backlog(repo, f"## 71. Moving thing\n\n{live}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "71", tmp_path / "gone", "seat")
    r = rows(repo)["71"]
    if live_open:
        assert r["verdict"] == "BLOCKING", r
        assert r["banner"] == "OPEN/prioritized", r
        assert r["item"] == "docs/BACKLOG.md", r
        assert "every copy is read" in r["why"], r
    else:
        assert r["verdict"] == "SUPERSEDED", r
        # `item` stays one path whatever the data; the why names every copy (review round two).
        assert "," not in r["item"], r
        assert "docs/BACKLOG.md" in r["why"] and "BACKLOG-CLOSED.md" in r["why"], r


def test_an_item_twice_in_one_file_is_held_if_either_copy_is_open(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP (item 2). The same rule inside one file: the second heading's OPEN copy holds."""
    backlog(
        repo,
        f"## 72. Twice\n\n> {SHIPPED} SHIPPED\n\nbody\n\n## 72. Twice\n\n> {IN_PROGRESS} open\n\nbody\n",
    )
    unmerged_branch(repo, "seat")
    write_claim(repo, "72", tmp_path / "gone", "seat")
    assert verdicts(repo)["72"] == "BLOCKING"


@pytest.mark.parametrize(
    "lead",
    [
        # MUST TRIP: an unknown symbol on a banner-shaped line beside a CLOSED status.
        f"> {UNKNOWN} a status added later\n> {SHIPPED} SHIPPED",
        # MUST TRIP: an unknown symbol also blocks a landing phrase, for item 1's reason.
        f"> {UNKNOWN} a status added later\n> **DO NOT REBUILD.**",
    ],
)
def test_an_unknown_status_glyph_holds_the_item(repo: Path, tmp_path: Path, lead: str) -> None:
    """Item 3: owed_ledger_acts.py never reads a row CLOSED when a banner-shaped line opens with a
    symbol it does not know, since a status the vault adds later may be an open one."""
    backlog(repo, f"## 73. Unknown\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "73", tmp_path / "gone", "seat")
    r = rows(repo)["73"]
    assert r["verdict"] == "BLOCKING", r
    assert r["banner"] == "UNKNOWN-STATUS/U+1F7E5", r


@pytest.mark.parametrize(
    "lead",
    [
        # A known decoration glyph is not a status, so the CLOSED line still decides.
        f"> {DECORATION} a note\n> {SHIPPED} SHIPPED",
        # A variation selector after the status glyph is part of the status.
        f"> {SHIPPED}\N{VARIATION SELECTOR-16} SHIPPED",
    ],
)
def test_controls_that_still_supersede(repo: Path, tmp_path: Path, lead: str) -> None:
    """THE CONTROLS for items 3 and 4: neither guard holds an item the vault's grammar reads CLOSED."""
    backlog(repo, f"## 74. Closed\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "74", tmp_path / "gone", "seat")
    assert verdicts(repo)["74"] == "SUPERSEDED"


@pytest.mark.parametrize(
    "lead,state",
    [
        # MUST TRIP: `\s` after the glyph matched the newline, so a lone glyph read as a status.
        (f"> {SHIPPED}\n> landed, maybe", "NO-BANNER"),
        # A lone OPEN glyph still holds: the guard cuts one way, so this is no loosening.
        (f"> {IN_PROGRESS}\n> {SHIPPED} SHIPPED", "OPEN/in progress"),
    ],
)
def test_a_status_glyph_alone_on_its_line_is_not_a_closed_status(
    repo: Path, tmp_path: Path, lead: str, state: str
) -> None:
    """Item 4: a status is `> `, the glyph and a space ON ONE LINE, as owed_ledger_acts.py reads it."""
    backlog(repo, f"## 75. Lone glyph\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "75", tmp_path / "gone", "seat")
    r = rows(repo)["75"]
    assert r["verdict"] == "BLOCKING", r
    assert r["banner"] == state, r


def test_json_reference_is_the_ledgers_and_the_engine_ref_is_named_apart(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP (item 6). The top-level `reference` is what the verdicts were read against. With an
    engine clone that has no origin/main, its ahead counts fall back to local main, while every
    verdict still came from the ledger's origin/main; the report said "main"."""
    backlog(repo, STUB)
    git(repo, "remote", "remove", "origin")
    write_claim(repo, "60", tmp_path / "gone", "seat")
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["reference"] == "origin/main", report
    assert report["sources"]["engine"]["reference"] == "main", report["sources"]
    assert report["sources"]["engine"]["sha"] == git(repo, "rev-parse", "main").strip()


@pytest.mark.parametrize("same_checkout", [True, False])
def test_a_ledger_repo_that_is_this_repositorys_history_refuses(
    repo: Path, tmp_path: Path, same_checkout: bool
) -> None:
    """MUST TRIP (item 10). A clone of this repository from before the ledger moved carries a full,
    stale ledger on its origin/main, and every other check passes on it. Sharing a root commit with
    this repository refuses. The control is the vault fixture, which the tests above adjudicate."""
    backlog(repo, f"## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n")
    write_claim(repo, "60", tmp_path / "gone", "seat")
    ledger = repo
    if not same_checkout:
        ledger = tmp_path / "old-engine-clone"
        subprocess.run(["git", "clone", "-q", str(repo), str(ledger)], check=True, timeout=TIMEOUT)
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(ledger))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "shares root commit" in combined, combined
    assert '"claims"' not in proc.stdout, combined


def test_a_stale_ledger_refuses_and_a_wider_bound_reads_it(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP (item 10). An item reopened since the checkout's last fetch still reads CLOSED there.
    The pinned commit's own date bounds that: older than -LedgerMaxAgeHours refuses, naming the
    fetch. The control is the same ledger under a bound wide enough to cover it."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    (vault / "docs" / "BACKLOG.md").write_text(
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n", encoding="utf-8"
    )
    git(vault, "add", "-A")
    when = "2026-01-01T00:00:00Z"
    subprocess.run(
        ["git", "-C", str(vault), "commit", "-qm", "dated"],
        check=True,
        capture_output=True,
        timeout=TIMEOUT,
        env=dict(os.environ, GIT_COMMITTER_DATE=when, GIT_AUTHOR_DATE=when),
    )
    git(vault, "push", "-q", "origin", "main")

    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "-LedgerMaxAgeHours 24" in combined, combined
    assert "fetch origin" in combined, combined
    assert '"claims"' not in proc.stdout, combined

    wide = verdicts(repo, "-LedgerRepo", str(vault), "-LedgerMaxAgeHours", "87600")
    assert wide["60"] == "SUPERSEDED"

    # A fetch of ANOTHER remote whose main sits at the same commit says nothing of origin
    # (review round two): it must not count as recent.
    mirror = tmp_path / "vault-mirror.git"
    subprocess.run(
        ["git", "clone", "-q", "--bare", str(tmp_path / "vault-origin.git"), str(mirror)],
        check=True,
        timeout=TIMEOUT,
    )
    git(vault, "remote", "add", "mirror", str(mirror))
    git(vault, "fetch", "-q", "mirror")
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    assert proc.returncode != 0, proc.stdout
    assert "does not name it as main" in _flat(proc.stderr), proc.stderr

    # A fetch into this checkout that names the same commit as main counts, though nobody merged
    # since: a quiet vault needs the fetch the refusal names, not a wider bound (review round one).
    git(vault, "fetch", "-q", "origin")
    assert verdicts(repo, "-LedgerRepo", str(vault))["60"] == "SUPERSEDED"


def _dated_commit(repo: Path, rel: str, text: str, when: str) -> None:
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-qm", "dated"],
        check=True,
        capture_output=True,
        timeout=TIMEOUT,
        env=dict(os.environ, GIT_COMMITTER_DATE=when, GIT_AUTHOR_DATE=when),
    )
    git(repo, "push", "-q", "origin", "main")


def test_a_ledger_dated_in_the_future_refuses(repo: Path, vault: Path, tmp_path: Path) -> None:
    """MUST TRIP on d3ed0883be9 (review round one). A tip dated ahead of the clock has a negative
    age, which passed every bound until that date arrived, however long ago it was fetched."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    _dated_commit(
        vault,
        "docs/BACKLOG.md",
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n",
        "2099-01-01T00:00:00Z",
    )
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "in the FUTURE" in combined, combined


def test_a_stale_ledger_without_ledger_repo_names_the_vault_remedy(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on d3ed0883be9 (review round one). Without -LedgerRepo this repository's stale
    ledger refuses first, and fetching it would only reach the stub refusal: the remedy is the
    vault, named the way every other refusal in that section names it."""
    write_claim(repo, "60", tmp_path / "gone", "seat")
    _dated_commit(
        repo,
        "docs/BACKLOG.md",
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n",
        "2026-01-01T00:00:00Z",
    )
    proc = adjudicate(repo, "-Json")
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "-LedgerMaxAgeHours 24" in combined, combined
    assert "pass -LedgerRepo" in combined, combined


def test_under_ledger_repo_an_unreadable_engine_main_does_not_call_itself_the_namespace(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP (item 11). Under -LedgerRepo this repository's main decides the ahead counts and the
    citations, not the namespace; a failure to read it says so. The control is the same failure
    without -LedgerRepo, where this repository's main IS the namespace and keeps its wording."""
    backlog(repo, STUB)
    git(repo, "remote", "remove", "origin")
    git(repo, "branch", "-m", "main", "trunk")
    write_claim(repo, "60", tmp_path / "gone", "seat")

    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "git rev-parse exited" in combined, combined
    assert "namespace" not in combined, combined
    assert "citations" in combined, combined

    proc = adjudicate(repo, "-Json")
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "against a namespace that was not read" in combined, combined


LSEP = "\N{LINE SEPARATOR}"


@pytest.mark.parametrize(
    "lead",
    [
        # An OPEN glyph mid-line, with no status line at all, still blocks the landing phrase.
        f"> **PARTIAL** {IN_PROGRESS} half B open. Half A HAS LANDED ON origin/main; DO NOT REBUILD it.",
        # An indented OPEN status line holds, though the status grammar reads column 0.
        f"  > {IN_PROGRESS} open, indented\n> {SHIPPED} SHIPPED",
        # An indented quote line ends owed_ledger_acts.py's banner block: a CLOSED line after it is
        # one the vault's own reading never sees.
        f"  > an indented note\n> {SHIPPED} SHIPPED",
        # Python's splitlines() breaks at U+2028: no space follows the glyph on that line.
        f"> {SHIPPED}{LSEP}maybe",
        # ... and the OPEN status after U+2028 is a line of its own there.
        f"> {SHIPPED} SHIPPED{LSEP}> {IN_PROGRESS} reopened",
    ],
)
def test_round_one_review_shapes_hold(repo: Path, tmp_path: Path, lead: str) -> None:
    """MUST TRIP on this branch's first head d3ed0883be9, where each read SUPERSEDED: the code-review
    round's measured shapes. Each differs from owed_ledger_acts.py's reading or lets a landing phrase
    release open work; the controls that still supersede are test_controls_that_still_supersede."""
    backlog(repo, f"## 76. Shape\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "76", tmp_path / "gone", "seat")
    r = rows(repo)["76"]
    assert r["verdict"] == "BLOCKING", r


@pytest.mark.parametrize(
    "body",
    [
        # A non-breaking space after `>`: origin/main's `^>\s` and owed_ledger_acts.py read the OPEN
        # status; round one's space-or-tab narrowed it away and released.
        f"## 77. T\n\n> {SHIPPED} SHIPPED half A\n>\N{NO-BREAK SPACE}{IN_PROGRESS} reopened\n\nb\n",
        # A U+2028 in the heading line: the OPEN status after it is a line of its own in Python.
        f"## 77. T{LSEP}> {IN_PROGRESS} reopened\n> {SHIPPED} SHIPPED\n\nb\n",
        # A heading after a U+2028 is a second copy of the item in Python.
        f"## 77. T\n\n> {SHIPPED} SHIPPED\n\nprose{LSEP}## 77. T\n\n> {IN_PROGRESS} open\n\nb\n",
        # A line holding only \x01 is NOT blank to Python's strip(), so owed_ledger_acts.py's banner
        # block ends there and never sees the CLOSED line below it. PowerShell's culture-aware `-eq`
        # read the line equal to '' and went on, then released. (The review's \x1f shape cannot
        # bite: that compare already reads \x1f as blank, as Python does.)
        f"## 77. T\n\n> a note\n\x01\n> {SHIPPED} SHIPPED\n\nb\n",
    ],
)
def test_round_two_review_shapes_hold(repo: Path, tmp_path: Path, body: str) -> None:
    """MUST TRIP on c43dbb47166, this branch's round-one head, where each read SUPERSEDED while
    owed_ledger_acts.py reads the row OPEN (review round two, measured there)."""
    backlog(repo, body)
    unmerged_branch(repo, "seat")
    write_claim(repo, "77", tmp_path / "gone", "seat")
    assert verdicts(repo)["77"] == "BLOCKING"


@pytest.mark.parametrize(
    "spelling",
    [
        "079",
        # Arabic-Indic seven and nine: int() reads them as 79 (review round two).
        "\N{ARABIC-INDIC DIGIT SEVEN}\N{ARABIC-INDIC DIGIT NINE}",
    ],
)
def test_a_zero_padded_heading_is_a_copy_of_the_same_item(
    repo: Path, tmp_path: Path, spelling: str
) -> None:
    """MUST TRIP on d3ed0883be9 (item 2, review rounds one and two). owed_ledger_acts.py keys a row
    by int(), so `## 079.` and `## 79.` are one row, OPEN if either copy is."""
    backlog(
        repo,
        f"## 79. Thing\n\n> {SHIPPED} SHIPPED\n\nbody\n\n"
        f"## {spelling}. Thing\n\n> {IN_PROGRESS} open\n\nb\n",
    )
    unmerged_branch(repo, "seat")
    write_claim(repo, "79", tmp_path / "gone", "seat")
    assert verdicts(repo)["79"] == "BLOCKING"


def test_a_shallow_clone_of_this_repository_is_refused_by_its_package(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP on d3ed0883be9 (item 10, review round one). A shallow clone's roots are its shallow
    boundary, so the shared-root sign misses it; this repository's package at the pinned commit does
    not."""
    (repo / "messagefoundry").mkdir()
    (repo / "messagefoundry" / "__init__.py").write_text("", encoding="utf-8")
    backlog(repo, f"## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n")
    write_claim(repo, "60", tmp_path / "gone", "seat")
    shallow = tmp_path / "shallow-engine-clone"
    subprocess.run(
        ["git", "clone", "-q", "--depth", "1", repo.resolve().as_uri(), str(shallow)],
        check=True,
        timeout=TIMEOUT,
    )
    assert git(shallow, "rev-parse", "--is-shallow-repository").strip() == "true"
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(shallow))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "carries this repository's package" in combined, combined


@pytest.mark.parametrize(
    "key,body,verdict",
    [
        # Shape 1: a line of control or zero-width characters. origin/main's culture compare reads it
        # blank and goes on to the OPEN line; the normalised reading ends the run there.
        (
            "80",
            f"## 80. T\n\n> {SHIPPED} SHIPPED half A\n\x01\n> {IN_PROGRESS} reopened\n\nb\n",
            "BLOCKING",
        ),
        (
            "80",
            f"## 80. T\n\n> {SHIPPED} SHIPPED half A\n\N{ZERO WIDTH SPACE}\n> {IN_PROGRESS} reopened\n\nb\n",
            "BLOCKING",
        ),
        # Shape 2: a U+2028 makes a CLOSED status line out of the tail of a prose line.
        (
            "80",
            f"## 80. T\n\n> Note: reopened, see below{LSEP}> {SHIPPED} SHIPPED\n\nb\n",
            "BLOCKING",
        ),
        # Shape 3: a U+2028 cuts a quote line, and its tail ends the run before the OPEN line.
        (
            "80",
            f"## 80. T\n\n> {SHIPPED} SHIPPED{LSEP}more prose\n> {IN_PROGRESS} reopened\n\nb\n",
            "BLOCKING",
        ),
        # Shape 4: a key spelled only as a zero-padded or non-ASCII-digit heading.
        ("81", f"## 081. T\n\n> {SHIPPED} SHIPPED\n\nb\n", "NO-ITEM"),
        (
            "81",
            f"## \N{ARABIC-INDIC DIGIT EIGHT}\N{ARABIC-INDIC DIGIT ONE}. T\n\n> {SHIPPED} SHIPPED\n\n"
            "b\n## 1. Admits the file\n",
            "NO-ITEM",
        ),
        # Shape 6 (review of 84e2fb72656): `##` and whitespace right after the heading on its own line.
        # origin/main's block ended there and read NO-BANNER.
        ("83", f"## 83. ## x\n\n> {SHIPPED} SHIPPED\n\nb\n", "BLOCKING"),
        ("83", f"## 83.\t##\tx\n\n> {SHIPPED} SHIPPED\n\nb\n", "BLOCKING"),
        ("83", f"## 83. ##\n\n> {SHIPPED} SHIPPED\n\nb\n", "BLOCKING"),
        # Shape 5: a heading that starts a line only after a U+2028.
        ("82", f"## 1. Other\n\nprose{LSEP}## 82. T\n\n> {SHIPPED} SHIPPED\n\nb\n", "NO-ITEM"),
    ],
)
def test_a_release_needs_both_readings(
    repo: Path, tmp_path: Path, key: str, body: str, verdict: str
) -> None:
    """MUST TRIP on f0710a8b7a8, which read each SUPERSEDED, and holds on origin/main (review round
    three, Manager repair). The normalised reading may only add what holds; the raw reading, origin/
    main's, still decides whether the key names an item and must protect it too."""
    backlog(repo, body)
    unmerged_branch(repo, "seat")
    write_claim(repo, key, tmp_path / "gone", "seat")
    assert verdicts(repo)[key] == verdict


@pytest.mark.skipif(
    os.environ.get("MEFOR_ADJUDICATE_TIMING") != "1",
    reason="a wall-clock comparison; opt in with MEFOR_ADJUDICATE_TIMING=1, so a loaded runner "
    "cannot fail a required leg on it",
)
def test_the_namespace_is_indexed_once_not_scanned_per_key(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP (item 8). Each key ran a regex over the whole corpus and copied everything after the
    match, about 2 s a key on a 34 MB ledger (measured 2026-11-29: 9.1 s for one key, 49.7 s for
    twenty). The headings are now indexed in one pass.

    SELF-CALIBRATING, so a slow runner slows both halves alike: the cost of 24 more keys is compared
    with a whole one-key run over the same ledger. Per-key scanning makes the extra keys cost several
    one-key runs; the index leaves them one git log each, well under one run. Every key reads OPEN and
    records no branch, so no per-key git work but the citation log runs on either path.
    """
    body = "lorem ipsum dolor sit amet " * 160 + "\n"
    items = "".join(f"## {i}. Item {i}\n\n> {IN_PROGRESS} open\n\n{body}\n" for i in range(1, 3001))
    backlog(repo, items)

    def timed(keys: range) -> float:
        for p in claims_dir(repo).glob("*.json"):
            p.unlink()
        for k in keys:
            write_claim(repo, str(k), tmp_path / "gone", "")
        start = time.monotonic()
        got = verdicts(repo)
        elapsed = time.monotonic() - start
        assert set(got) == {str(k) for k in keys} and set(got.values()) == {"BLOCKING"}, got
        return elapsed

    # The best of two runs a side, so one slow moment on a shared runner cannot decide it.
    one = min(timed(range(3000, 3001)), timed(range(3000, 3001)))
    many = min(timed(range(2976, 3001)), timed(range(2976, 3001)))
    assert many - one < 2 * one, f"24 more keys cost {many - one:.1f}s against {one:.1f}s for one"


# ===================================================================================================
# BACKLOG #5480: THE LANDER'S HOLD ON 64695101cd3. Each test below that says MUST TRIP fails on the
# script at 64695101cd3 and passes after the repair.
# ===================================================================================================


def _commit_blobs(repo: Path, files: dict[str, str]) -> None:
    """Commit ``files`` through the index alone and publish. Two paths that differ only in case
    cannot both stand in a Windows working tree, but git's tree holds them apart."""
    for rel, text in files.items():
        blob = (
            subprocess.run(
                ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
                input=text.encode("utf-8"),
                capture_output=True,
                check=True,
                timeout=TIMEOUT,
            )
            .stdout.decode("ascii")
            .strip()
        )
        git(
            repo,
            "-c",
            "core.ignorecase=false",
            "update-index",
            "--add",
            "--cacheinfo",
            f"100644,{blob},{rel}",
        )
    git(repo, "commit", "-qm", "files by the index")
    git(repo, "push", "-q", "origin", "main")


def test_backlog_files_differing_only_in_case_are_each_read(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP (hold item 1). PowerShell's tables fold case, so `BACKLOG-old.md`, holding no item,
    overwrote `BACKLOG-OLD.md`, whose copy of item 7 reads OPEN, and the live CLOSED copy released
    the claim. origin/main admitted only files holding an item heading and printed BLOCKING."""
    backlog(repo, f"## 7. Thing\n\n> {SHIPPED} SHIPPED\n\nbody\n")
    unmerged_branch(repo, "seat")
    _commit_blobs(
        repo,
        {
            "docs/archive/backlog/BACKLOG-OLD.md": (
                f"# Old\n\n## 7. Thing\n\n> {PRIORITIZED} reopened\n\nbody\n"
            ),
            "docs/archive/backlog/BACKLOG-old.md": "# Notes\n\nNo item here.\n",
        },
    )
    names = git(repo, "ls-tree", "-r", "--name-only", "origin/main", "--", "docs/archive/backlog/")
    assert len(names.split()) == 2, names
    write_claim(repo, "7", tmp_path / "gone", "seat")
    r = rows(repo)["7"]
    assert r["verdict"] == "BLOCKING", r
    assert r["banner"] == "OPEN/prioritized", r
    assert r["item"] == "docs/archive/backlog/BACKLOG-OLD.md", r


_FAKE_SSH = (
    "import os, subprocess, sys\n"
    "sys.exit(subprocess.call(['git', 'upload-pack', os.environ['FAKE_SSH_REPO']]))\n"
)


@pytest.mark.parametrize(
    "form",
    [
        # MUST TRIP: git's FETCH_HEAD drops the `user@` of an scp-style URL.
        "scp-user",
        # MUST TRIP: git drops a `.git` suffix case-sensitively, so a `.GIT` suffix stays.
        "upper-git",
        # Controls the old normalisation already matched.
        "scp-no-user",
        "ssh-scheme-user",
        "local-trailing-slash",
    ],
)
def test_fetch_head_counts_for_each_origin_form(
    repo: Path, vault: Path, tmp_path: Path, form: str
) -> None:
    """Hold item 2. The stale-ledger refusal tells the reader to fetch, and a real fetch must then
    count however origin is spelled; for these forms the refusal came back after its own remedy.
    Each fetch is real: the ssh forms run through a stand-in for ssh serving the vault's origin."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    _dated_commit(
        vault,
        "docs/BACKLOG.md",
        f"# Backlog\n\n## 60. Shipped thing\n\n> {SHIPPED} SHIPPED\n\nbody\n",
        "2026-01-01T00:00:00Z",
    )
    origin = tmp_path / "vault-origin.git"
    url = {
        "scp-user": "git@fakehost.invalid:org/ledger.git",
        "upper-git": str(tmp_path / "vault-origin.GIT"),
        "scp-no-user": "fakehost.invalid:org/ledger.git",
        "ssh-scheme-user": "ssh://git@fakehost.invalid/org/ledger.git",
        "local-trailing-slash": str(origin) + "/",
    }[form]
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    assert proc.returncode != 0, proc.stdout
    assert "fetch origin" in _flat(proc.stderr), proc.stderr

    git(vault, "remote", "set-url", "origin", url)
    fake = tmp_path / "fake_ssh.py"
    fake.write_text(_FAKE_SSH, encoding="utf-8")
    env = dict(
        os.environ,
        GIT_SSH_COMMAND=f'"{Path(sys.executable).as_posix()}" "{fake.as_posix()}"',
        GIT_SSH_VARIANT="simple",
        FAKE_SSH_REPO=str(origin),
    )
    subprocess.run(
        ["git", "-C", str(vault), "fetch", "-q", "origin"],
        check=True,
        capture_output=True,
        timeout=TIMEOUT,
        env=env,
    )
    fetch_head = (vault / ".git" / "FETCH_HEAD").read_text(encoding="utf-8")
    assert "branch 'main' of" in fetch_head, fetch_head
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    assert proc.returncode == 0, (fetch_head, proc.stderr)
    assert {c["key"]: c["verdict"] for c in json.loads(proc.stdout)["claims"]}["60"] == "SUPERSEDED"


def test_the_package_refusal_names_both_causes_and_a_remedy_for_each(
    repo: Path, vault: Path, tmp_path: Path
) -> None:
    """MUST TRIP (hold item 3). The vault carried this repository's package until 2026-09-26, so a
    vault checkout last fetched before then carries it too, and fetching is its remedy. The refusal
    called every such checkout an engine checkout."""
    backlog(repo, STUB)
    write_claim(repo, "60", tmp_path / "gone", "seat")
    _publish(vault, "messagefoundry/__init__.py", "")
    proc = adjudicate(repo, "-Json", "-LedgerRepo", str(vault))
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "carries this repository's package" in combined, combined
    assert "an engine checkout" in combined, combined
    assert "before 2026-09-26" in combined, combined
    assert "fetch origin" in combined, combined
    assert '"claims"' not in proc.stdout, combined


def test_a_stale_stub_without_ledger_repo_points_to_the_vault_first(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP (hold item 4). Without -LedgerRepo and with this repository's main older than the
    bound, origin/main's first answer is the stub refusal, which names the vault. The age check ran
    first and asked for a fetch, which would only reach the stub refusal."""
    write_claim(repo, "60", tmp_path / "gone", "seat")
    _dated_commit(repo, "docs/BACKLOG.md", "# Backlog\n\n" + STUB, "2026-01-01T00:00:00Z")
    proc = adjudicate(repo, "-Json")
    combined = _flat(proc.stderr + proc.stdout)
    assert proc.returncode != 0, combined
    assert "no backlog item heading found" in combined, combined
    assert "pass -LedgerRepo" in combined, combined
    assert "-LedgerMaxAgeHours" not in combined, combined


def _key_line(stdout: str, key: str) -> str:
    lines = [ln for ln in stdout.splitlines() if re.match(rf"^\s+{key}\s+(?:.*; item )?reads ", ln)]
    assert len(lines) == 1, (key, stdout)
    return lines[0]


def test_each_blocking_key_prints_its_own_state_and_copies(repo: Path, tmp_path: Path) -> None:
    """MUST TRIP (hold item 5). Keys 5 and 6 share a branch and only 5 stands twice; the roll-up
    printed the first key's sentence for the branch, so it said the item stood twice for both."""
    _publish(
        repo,
        "docs/archive/backlog/BACKLOG-CLOSED.md",
        f"# Closed\n\n## 5. Five\n\n> {PRIORITIZED} open\n\nbody\n",
    )
    backlog(
        repo,
        f"## 5. Five\n\n> {PRIORITIZED} open\n\nbody\n\n## 6. Six\n\n> {IN_PROGRESS} open\n\nbody\n",
    )
    unmerged_branch(repo, "seat")
    write_claim(repo, "5", tmp_path / "gone", "seat")
    write_claim(repo, "6", tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    five, six = _key_line(proc.stdout, "5"), _key_line(proc.stdout, "6")
    assert "OPEN/prioritized" in five and "stands 2 times" in five, five
    assert "OPEN/in progress" in six and "stands" not in six, six
    assert proc.stdout.count("stands 2 times") == 1, proc.stdout
    assert "release all 2" in proc.stdout, proc.stdout


@pytest.mark.parametrize("branch", ["seat", ""])
def test_a_hold_that_is_not_a_plain_open_names_the_ledger_remedy(
    repo: Path, tmp_path: Path, branch: str
) -> None:
    """MUST TRIP (hold item 5). A SHIPPED item beside an unknown symbol is held, and the report said
    nothing protected it, that it was unbuilt, and to land or abandon the branch. The cause is the
    ledger row, and so is the remedy."""
    backlog(repo, f"## 73. Unknown\n\n> {UNKNOWN} a status added later\n> {SHIPPED} SHIPPED\n\nb\n")
    if branch:
        unmerged_branch(repo, branch)
    write_claim(repo, "73", tmp_path / "gone", branch)
    r = rows(repo)["73"]
    assert r["verdict"] == "BLOCKING", r
    assert "U+1F7E5" in r["why"] and "Correct the ledger row" in r["why"], r
    assert "owed_ledger_acts.py" in r["why"], r
    assert "nothing on" not in r["why"], r
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    assert "U+1F7E5" in _key_line(proc.stdout, "73"), proc.stdout
    assert "Correct the ledger row" in proc.stdout, proc.stdout
    for false_text in ("nothing on", "unbuilt", "abandon"):
        assert false_text not in proc.stdout, (false_text, proc.stdout)


@pytest.mark.parametrize(
    "archive,live,plain",
    [
        # Copies that disagree, one protecting the item: the row is the ledger's to correct.
        (f"> {SHIPPED} SHIPPED", f"> {PRIORITIZED} reopened", False),
        # A copy with no status line is the ledger's to correct too.
        ("plain prose", f"> {PRIORITIZED} open", False),
        # Every copy reads as one open status: open work, the branch decision.
        (f"> {IN_PROGRESS} open", f"> {PRIORITIZED} open", True),
    ],
)
def test_disagreeing_copies_name_the_ledger_remedy_and_open_ones_the_branch(
    repo: Path, tmp_path: Path, archive: str, live: str, plain: bool
) -> None:
    """Only a hold whose every copy reads as one open status keeps the branch decision; any other
    names each file's state and the ledger remedy instead."""
    _publish(repo, "docs/archive/backlog/BACKLOG-CLOSED.md", f"# C\n\n## 84. T\n\n{archive}\n\nb\n")
    backlog(repo, f"## 84. T\n\n{live}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "84", tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    line = _key_line(proc.stdout, "84")
    assert "BACKLOG-CLOSED.md reads" in line and "docs/BACKLOG.md reads" in line, line
    if plain:
        assert "release all 1" in proc.stdout, proc.stdout
        assert "Correct the ledger row" not in proc.stdout, proc.stdout
    else:
        assert "Correct the ledger row" in proc.stdout, proc.stdout
        assert ("readings disagree" in proc.stdout) == (SHIPPED in archive), proc.stdout
        assert "abandon" not in proc.stdout, proc.stdout


@pytest.mark.parametrize(
    "lead",
    [
        # origin/main released each of these; the row, not the branch, is what must change.
        f"> {SHIPPED}\n> landed in PR 12",
        f"> {SHIPPED}\N{NO-BREAK SPACE}SHIPPED",
        f"  > a note\n> {SHIPPED} SHIPPED",
        f"  > {IN_PROGRESS} indented\n> {SHIPPED} SHIPPED",
        f"> was {IN_PROGRESS}. THE BUILD HAS LANDED. DO NOT REBUILD.",
        # origin/main held these and gave the branch decision.
        "plain prose",
        f"> **PARTIAL** {IN_PROGRESS} half B open",
        f"> {PRIORITIZED} open\n> {SHIPPED} SHIPPED",
        f"> {PRIORITIZED} open\n> {UNKNOWN} later",
    ],
)
def test_a_row_that_does_not_read_as_one_status_names_the_ledger_remedy(
    repo: Path, tmp_path: Path, lead: str
) -> None:
    """MUST TRIP: each read as a plain OPEN, so the report said to land or abandon the branch."""
    backlog(repo, f"## 85. T\n\n{lead}\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "85", tmp_path / "gone", "seat")
    r = rows(repo)["85"]
    assert r["verdict"] == "BLOCKING", r
    assert "Correct the ledger row" in r["why"] and "nothing on" not in r["why"], r
    assert ("U+1F7E5" in r["why"]) == (UNKNOWN in lead), r
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    assert "abandon" not in proc.stdout and "key(s) that read" not in proc.stdout, proc.stdout


def test_a_branch_with_both_kinds_of_hold_offers_the_decision_for_the_plain_open_key_alone(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP: keys 88 (no status) and 89 (a closed symbol beside the open one) were listed
    under the land-or-abandon decision with key 87."""
    backlog(
        repo,
        f"## 87. T\n\n> {PRIORITIZED} open\n\nb\n\n## 88. T\n\nplain prose\n\n"
        f"## 89. T\n\n> {PRIORITIZED} open\n> {SHIPPED}\n\nb\n",
    )
    unmerged_branch(repo, "seat")
    for key in ("87", "88", "89"):
        write_claim(repo, key, tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert proc.returncode == 0, proc.stderr
    assert "for the 1 key(s) that read as one open status (87), one decision" in proc.stdout, (
        proc.stdout
    )
    assert proc.stdout.count("abandon") == 1, proc.stdout
    assert proc.stdout.count("Correct the ledger row") == 2, proc.stdout
    assert "opens with a closed status symbol" in proc.stdout, proc.stdout


def test_an_open_row_with_a_landing_phrase_keeps_the_branch_decision(
    repo: Path, tmp_path: Path
) -> None:
    """Control: one OPEN status line is a plain OPEN, whatever its prose says."""
    backlog(repo, f"## 86. T\n\n> {PRIORITIZED} open\n> Half A: DO NOT REBUILD\n\nbody\n")
    unmerged_branch(repo, "seat")
    write_claim(repo, "86", tmp_path / "gone", "seat")
    proc = adjudicate(repo)
    assert "release all 1" in proc.stdout, proc.stdout
    assert "Correct the ledger row" not in proc.stdout, proc.stdout


def test_a_key_only_the_dropped_file_of_a_case_pair_holds_is_not_released(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP: origin/main read only the second file of the pair, so key 7 was NO-ITEM
    there, not released. A key the second file holds still supersedes."""
    backlog(repo, f"## 9. Nine\n\n> {PRIORITIZED} open\n\nbody\n")
    _commit_blobs(
        repo,
        {
            "docs/archive/backlog/BACKLOG-OLD.md": f"# O\n\n## 7. T\n\n> {SHIPPED} S\n\nb\n",
            "docs/archive/backlog/BACKLOG-old.md": f"# N\n\n## 8. T\n\n> {SHIPPED} S\n\nb\n",
        },
    )
    write_claim(repo, "7", tmp_path / "gone", "seat")
    write_claim(repo, "8", tmp_path / "gone", "seat")
    got = rows(repo)
    assert {k: v["verdict"] for k, v in got.items()} == {"7": "NO-ITEM", "8": "SUPERSEDED"}
    assert "BACKLOG-OLD.md" in got["7"]["why"] and "Rename" in got["7"]["why"], got["7"]


def test_of_three_files_differing_only_in_case_only_the_last_may_release(
    repo: Path, tmp_path: Path
) -> None:
    """MUST TRIP: key 7 stands in both dropped files, and the report names both. Control: key 6,
    OPEN in a dropped file, is still held, and key 8, in the last file, still supersedes."""
    backlog(repo, f"## 9. Nine\n\n> {PRIORITIZED} open\n\nbody\n")
    seven = f"# F\n\n## 7. T\n\n> {SHIPPED} S\n\nb\n"
    _commit_blobs(
        repo,
        {
            "docs/archive/backlog/BACKLOG-OLD.md": seven,
            "docs/archive/backlog/BACKLOG-Old.md": (
                f"{seven}\n## 6. T\n\n> {PRIORITIZED} reopened\n\nb\n"
            ),
            "docs/archive/backlog/BACKLOG-old.md": f"# N\n\n## 8. T\n\n> {SHIPPED} S\n\nb\n",
        },
    )
    for key in ("6", "7", "8"):
        write_claim(repo, key, tmp_path / "gone", "seat")
    got = rows(repo)
    assert {k: v["verdict"] for k, v in got.items()} == {
        "6": "BLOCKING",
        "7": "NO-ITEM",
        "8": "SUPERSEDED",
    }
    why = got["7"]["why"]
    assert "BACKLOG-OLD.md" in why and "BACKLOG-Old.md" in why, why
    assert "BACKLOG-old.md" not in why and " only in " not in why.split("Rename")[0], why


def _ps_codepoints(line_marker: str) -> set[str]:
    """The code points written on the one script line holding ``line_marker``."""
    text = ADJUDICATE.read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if line_marker in ln]
    assert len(lines) == 1, (line_marker, lines)
    return {chr(int(h, 16)) for h in re.findall(r"0x([0-9A-Fa-f]+)", lines[0])}


def test_the_status_grammar_is_owed_ledger_acts_own() -> None:
    """Item 9: the vault grammar is restated here and in owed_ledger_acts.py. A PowerShell script
    cannot share the Python parser without depending on an interpreter, so the GLYPH LISTS are held
    equal instead: a status glyph or decoration added to one and not the other fails here. Only the
    lists: the line, heading and block rules are restated by hand, and the shape tests above pin
    them one case at a time, not against owed_ledger_acts.py."""
    spec = importlib.util.spec_from_file_location(
        "owed_ledger_acts_for_adjudicate", ROOT / "scripts" / "coord" / "owed_ledger_acts.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    assert _ps_codepoints("= 'shipped';") == set(mod._CLOSED_GLYPHS)
    assert _ps_codepoints("= 'prioritized';") == set(mod._OPEN_GLYPHS)
    assert _ps_codepoints("foreach ($cp in @(") == set(mod._DECORATION)
