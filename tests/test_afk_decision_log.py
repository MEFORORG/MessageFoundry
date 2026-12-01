# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""scripts/coord/decision.ps1: the AFK-autonomy decision log (ADR 0211).

Each test drives the real script against a fake gh (tests/_fake_gh.py) from a sandbox git
repository, so the vault it writes is a JSON file and the spool is the sandbox's own.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests._fake_gh import (
    COORD,
    GUARDED_TIMEOUT_S,
    ROOT,
    Sandbox,
    id_day,
    make_sandbox,
    utc_day_now,
    utc_day_with_room,
    with_default,
)

DECISION = COORD / "decision.ps1"

pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not on PATH")

# B_DECISION is reviewed, so -Log's class B gate does not run on it. Unreviewed, -Log would exit 11
# or 12 with the gate's answer, and its cost rung would read the host account's usage files. These
# tests are about the log's storage; tests/test_afk_gate.py holds the unreviewed path.
B_UNREVIEWED = (
    "-Log",
    "-Item",
    "3905",
    "-Class",
    "B",
    "-Seat",
    "manager",
    "-Recommendation",
    "split the fix into two PRs",
    "-Alternative",
    "one PR",
    "-Predicate",
    "live-state=gh pr view 2460 read at 17:02Z\nclaims=claim.ps1 -List shows no other holder",
    "-Undo",
    "close the second PR",
    "-Confidence",
    "80",
)
B_DECISION = (*B_UNREVIEWED, "-Reviewed", "yes", "-ReviewedBy", "a fresh-context reviewer")


@pytest.fixture
def sb(tmp_path: Path) -> Sandbox:
    s = make_sandbox(tmp_path)
    # -List -Seat joins aliases through the roster, as a checkout has it (BACKLOG #5597).
    roster = s.repo / "docs" / "roles"
    roster.mkdir(parents=True)
    shutil.copy2(ROOT / "docs" / "roles" / "seats.json", roster / "seats.json")
    return s


def _comments(sb: Sandbox) -> list[str]:
    return [c["body"] for i in sb.issues() for c in i["comments"]]


def _logged_id(stdout: str) -> str:
    line = next(ln for ln in stdout.splitlines() if ln.startswith("LOGGED "))
    return line.split()[1]


def _list(sb: Sandbox, *args: str) -> list[dict[str, Any]]:
    # Two days ending the listing's own, unless a test names its window: a record a test logged
    # just before UTC midnight is still in the window when the listing runs just after it.
    proc = sb.run(DECISION, "-List", "-Json", *with_default(args, "-Days", "2"))
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    rows: list[dict[str, Any]] = json.loads(proc.stdout) if proc.stdout.strip() else []
    return rows


def test_log_posts_one_comment_to_the_days_issue_with_the_full_schema(sb: Sandbox) -> None:
    before = utc_day_now()
    proc = sb.run(DECISION, *B_DECISION)
    after = utc_day_now()
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert proc.stdout.strip().endswith("posted")
    issues = sb.issues()
    did = _logged_id(proc.stdout)
    assert id_day(did) in {before, after}, "the id is not dated on the UTC day it was logged"
    assert [i["title"] for i in issues] == [f"decision-log {id_day(did)}"]
    assert issues[0]["labels"] == ["decision-log"]
    (body,) = _comments(sb)
    assert body.startswith("<!-- mefor-decision v1 -->")
    rec = _list(sb)[0]
    assert rec["id"] == did
    assert rec["class"] == "B" and rec["item"] == "3905" and rec["seat"] == "manager"
    assert rec["predicates"] == [
        {"name": "live-state", "evidence": "gh pr view 2460 read at 17:02Z"},
        {"name": "claims", "evidence": "claim.ps1 -List shows no other holder"},
    ]
    assert rec["alternatives"] == ["one PR"]
    assert rec["undo"] == "close the second PR" and rec["confidence"] == 80
    assert rec["reviewed"] == "yes" and rec["reviewedBy"] == "a fresh-context reviewer"
    assert rec["outcome"] == "pending" and rec["gate"] == "" and rec["buildsOn"] == []
    assert rec["tags"] == []
    assert rec["session"] == "sess-test-0001" and rec["posted"] is True
    assert sb.spool() == [], "a posted record stayed in the spool"


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_a_second_record_reuses_the_days_issue_from_the_local_cache(sb: Sandbox) -> None:
    utc_day_with_room()  # both records must land on one day's issue
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    before = len(sb.calls)
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    assert len(sb.issues()) == 1
    assert len(_comments(sb)) == 2
    # One request per record once the day's issue number is cached: the post itself.
    methods = [c[2] if c[1] == "-X" else "GET" for c in sb.calls[before:]]
    assert methods == ["POST"], sb.calls[before:]


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_a_cached_issue_that_is_gone_is_listed_again_on_the_next_flush(sb: Sandbox) -> None:
    day = utc_day_with_room()  # the second record must land on the day the cache names
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    cache = sb.coord / "decisions" / "issues.json"
    cache.write_text(json.dumps({f"MEFORORG/MessageFoundry-vault|{day}": 99}), encoding="utf-8")
    assert sb.run(DECISION, *B_DECISION).returncode == 4
    assert sb.run(DECISION, "-Flush").returncode == 0
    assert len(_comments(sb)) == 2


def test_the_whole_issue_listing_is_read_not_only_its_first_page(sb: Sandbox) -> None:
    """A day behind 100 newer issues is still found: the listing is paginated."""
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    state = sb.state
    store = state["repos"]["MEFORORG/MessageFoundry-vault"]
    for n in range(150):
        store["issues"].append(
            {
                "number": n + 2,
                "title": f"decision-log 2027-{1 + n // 28:02d}-{1 + n % 28:02d}",
                "labels": ["decision-log"],
                "comments": [],
            }
        )
    sb.state_path.write_text(json.dumps(state), encoding="utf-8")
    assert len(_list(sb)) == 1
    listing = next(c for c in sb.calls[::-1] if any("/issues?" in a for a in c))
    assert "--paginate" in listing and "--slurp" in listing


def test_no_post_spools_with_no_network_call_and_flush_posts_it(sb: Sandbox) -> None:
    proc = sb.run(DECISION, *B_DECISION, "-NoPost")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().endswith("spooled")
    assert sb.calls == [], "-NoPost called gh"
    assert len(sb.spool()) == 1
    flushed = sb.run(DECISION, "-Flush")
    assert flushed.returncode == 0, flushed.stderr
    assert "posted=1 failed=0" in flushed.stdout
    assert len(_comments(sb)) == 1 and sb.spool() == []


def test_a_failed_post_keeps_the_record_spooled_and_says_so(sb: Sandbox) -> None:
    sb.set_state(fail=True)
    proc = sb.run(DECISION, *B_DECISION)
    assert proc.returncode == 4, (proc.stdout, proc.stderr)
    assert proc.stdout.strip().endswith("spooled")
    assert "NOT POSTED, still spooled" in proc.stderr
    assert len(sb.spool()) == 1
    sb.set_state(fail=False)
    assert sb.run(DECISION, "-Flush").returncode == 0
    assert len(_comments(sb)) == 1


def test_list_merges_the_spool_marks_it_and_filters_by_seat_and_item(sb: Sandbox) -> None:
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    other = ("-Log", "-Item", "77", "-Class", "C", "-Seat", "lander", "-Recommendation", "ask")
    assert sb.run(DECISION, *other, "-NoPost").returncode == 0
    rows = _list(sb)
    assert sorted(r["item"] for r in rows) == ["3905", "77"]
    assert {r["item"]: r["posted"] for r in rows} == {"3905": True, "77": False}
    assert [r["item"] for r in _list(sb, "-Seat", "lander")] == ["77"]
    assert [r["item"] for r in _list(sb, "-Item", "3905")] == ["3905"]
    assert _list(sb, "-Day", "2001-01-01") == []


def test_list_by_seat_matches_an_alias_and_flags_a_missing_roster(sb: Sandbox) -> None:
    """BACKLOG #5597: -List -Seat matches by roster name, and without the roster says it is partial."""
    other = ("-Log", "-Item", "77", "-Class", "C", "-Seat", " Land ", "-Recommendation", "ask")
    assert sb.run(DECISION, *other, "-NoPost").returncode == 0
    assert [r["item"] for r in _list(sb, "-Seat", "lander")] == ["77"]
    (sb.repo / "docs" / "roles" / "seats.json").unlink()
    proc = sb.run(DECISION, "-List", "-Json", "-Days", "2", "-Seat", "lander")
    assert proc.returncode == 4 and "seat roster" in proc.stderr, (proc.stdout, proc.stderr)


def test_a_record_posted_twice_lists_once(sb: Sandbox) -> None:
    """A lost response re-posts a record; the reader drops the duplicate by id."""
    assert sb.run(DECISION, *B_DECISION).returncode == 0
    state = sb.state
    issue = state["repos"]["MEFORORG/MessageFoundry-vault"]["issues"][0]
    issue["comments"].append(dict(issue["comments"][0], id=2))
    sb.state_path.write_text(json.dumps(state), encoding="utf-8")
    assert len(_list(sb)) == 1


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_list_says_incomplete_when_the_vault_cannot_be_read(sb: Sandbox) -> None:
    # The one listing with the default window, today only, so the record must be logged today.
    utc_day_with_room()
    assert sb.run(DECISION, *B_DECISION, "-NoPost").returncode == 0
    sb.set_state(fail=True)
    proc = sb.run(DECISION, "-List")
    assert proc.returncode == 4, (proc.stdout, proc.stderr)
    assert "INCOMPLETE" in proc.stderr
    assert "[spooled, not posted]" in proc.stdout


# Class C, which -Log's class B gate does not run on, for the reason at B_DECISION: these tests
# are about the seat lookup.
LOG_NO_SEAT = ("-Log", "-Item", "1", "-Class", "C", "-Recommendation", "x", "-NoPost")
SID = "sess-test-0001"


def _box_keys(sb: Sandbox) -> tuple[str, str]:
    """This sandbox worktree's (host-keyed, legacy path-only) seat box keys, from mail-key.ps1."""
    script = (
        ". ./scripts/coord/mail-key.ps1; . ./scripts/coord/coord-root.ps1; "
        "$wt = (Resolve-Path -LiteralPath (git rev-parse --show-toplevel)).Path; "
        "ConvertTo-BoxKey -Path $wt; ConvertTo-LegacyBoxKey -Path $wt"
    )
    out = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        cwd=str(sb.repo),
        capture_output=True,
        text=True,
        timeout=GUARDED_TIMEOUT_S,
        check=True,
    ).stdout.split()
    assert len(out) == 2, out
    return out[0], out[1]


def _seat_file(seats: Path, box: str, rec: dict[str, Any] | str, sid: str = SID) -> None:
    (seats / box).mkdir(parents=True, exist_ok=True)
    body = rec if isinstance(rec, str) else json.dumps(rec)
    (seats / box / f"{sid}.json").write_text(body, encoding="utf-8")


def _logged_seat(sb: Sandbox, **extra: str) -> str:
    proc = sb.run(DECISION, *LOG_NO_SEAT, **extra)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    return str(_list(sb)[0]["seat"])


def test_the_seat_defaults_to_the_sessions_declared_seat(sb: Sandbox) -> None:
    hosted, _ = _box_keys(sb)
    _seat_file(sb.coord / "seats", hosted, {"seat": "builder"})
    assert _logged_seat(sb) == "builder"


def test_the_newer_of_the_two_boxes_names_the_seat(sb: Sandbox) -> None:
    """A session that declared before the host joined the box key keeps a record under the
    path-only key (docs/COORD-SHARED-ROOT.md, step 4). Whichever of this worktree's two records
    was written last names the seat, as seat.ps1 picks its prior.

    Both directions run in ONE sandbox, so the two box names and their listing order are the same
    for both. A lookup that takes whichever box it meets first returns the same box twice and
    fails one direction, whatever order the file system lists them in."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    old = {"asOf": "2026-10-20T08:00:00Z", "writes": 9, "seatSource": "declared"}
    new = {"asOf": "2026-10-22T08:00:00Z", "writes": 2, "seatSource": "declared"}
    got: dict[str, str] = {}
    for item, newer in (("101", "hosted"), ("102", "legacy")):
        _seat_file(seats, hosted, {**(new if newer == "hosted" else old), "seat": "hosted-seat"})
        _seat_file(seats, legacy, {**(new if newer == "legacy" else old), "seat": "legacy-seat"})
        args = ("-Log", "-Item", item, "-Class", "C", "-Recommendation", "x", "-NoPost")
        proc = sb.run(DECISION, *args)
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        got[newer] = next(str(r["seat"]) for r in _list(sb) if str(r["item"]) == item)
    assert got == {"hosted": "hosted-seat", "legacy": "legacy-seat"}


def test_a_declared_seat_beats_a_newer_derived_one(sb: Sandbox) -> None:
    """seat.ps1's rule: declared wins, and a derived seat fills only a vacuum."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    old = {"seat": "builder", "seatSource": "declared", "asOf": "2026-10-20T08:00:00Z"}
    new = {"seat": "manager", "seatSource": "derived:caller", "asOf": "2026-10-22T08:00:00Z"}
    _seat_file(seats, legacy, old)
    _seat_file(seats, hosted, new)
    assert _logged_seat(sb) == "builder"


def test_only_this_worktrees_boxes_on_this_host_are_read(sb: Sandbox) -> None:
    """A legacy record stamped by another PC, and the same session id in another worktree's box,
    are not this seat, however new they are."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    newest = "2026-10-23T08:00:00Z"
    _seat_file(seats, hosted, {"seat": "manager", "asOf": "2026-10-20T08:00:00Z"})
    _seat_file(seats, legacy, {"seat": "other-pc", "host": "OTHER-PC", "asOf": newest})
    _seat_file(seats, "aaa-elsewhere-0000", {"seat": "elsewhere", "asOf": newest})
    _seat_file(seats, "zzz-elsewhere-ffff", {"seat": "elsewhere", "asOf": newest})
    assert _logged_seat(sb) == "manager"


def test_a_bad_sort_key_does_not_drop_the_seat(sb: Sandbox) -> None:
    hosted, _ = _box_keys(sb)
    _seat_file(sb.coord / "seats", hosted, {"seat": "lander", "asOf": "not a date", "writes": "x"})
    assert _logged_seat(sb) == "lander"


def test_an_unreadable_box_beside_a_readable_one_still_names_the_seat(sb: Sandbox) -> None:
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    _seat_file(seats, hosted, "{not json")
    _seat_file(seats, legacy, {"seat": "builder", "asOf": "2026-10-20T08:00:00Z"})
    assert _logged_seat(sb) == "builder"


def test_an_offsetless_asof_is_read_as_utc(sb: Sandbox) -> None:
    """An asOf with no offset is UTC, never local time. Read as local, 08:00 on a PC behind UTC
    would outrank 09:00Z. This proves nothing on a PC at UTC or ahead of it."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    _seat_file(seats, hosted, {"seat": "naive", "asOf": "2026-10-22T08:00:00"})
    _seat_file(seats, legacy, {"seat": "zulu", "asOf": "2026-10-22T09:00:00Z"})
    assert _logged_seat(sb) == "zulu"


@pytest.mark.skipif(os.name != "nt", reason="the shared-root probe is exercised on Windows")
def test_the_seat_is_read_from_the_shared_root_seat_ps1_writes(sb: Sandbox, tmp_path: Path) -> None:
    """seats/ is a shared kind: seat.ps1 writes it on the resolved shared root, so the lookup reads
    it there too, and a stale copy on the local root is not the seat."""
    hosted, _ = _box_keys(sb)
    shared = tmp_path / "shared-root"
    shared.mkdir()
    _seat_file(shared / "seats", hosted, {"seat": "manager", "asOf": "2026-10-20T08:00:00Z"})
    _seat_file(sb.coord / "seats", hosted, {"seat": "stale-local", "asOf": "2026-10-22T08:00:00Z"})
    proc = sb.run(DECISION, *LOG_NO_SEAT, MEFOR_COORD_ROOT=str(shared))
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert _list(sb)[0]["seat"] == "manager"


def test_the_seat_file_is_found_by_seat_ps1s_session_key(sb: Sandbox) -> None:
    """seat.ps1 names the file by a sanitised key, so an id holding `:` is found under `-`."""
    hosted, _ = _box_keys(sb)
    _seat_file(sb.coord / "seats", hosted, {"seat": "lander"}, sid="local-a.b-c")
    assert _logged_seat(sb, CLAUDE_CODE_SESSION_ID="local:a.b-c") == "lander"


def test_an_empty_record_skips_only_itself(sb: Sandbox) -> None:
    """`{}` parses to an object with no properties. Under StrictMode it once threw outside the
    per-record guard, so the valid record in the other box lost its seat too. Both directions run,
    so whichever box is read first holds the empty record once."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    got: dict[str, str] = {}
    for item, empty in (("201", hosted), ("202", legacy)):
        valid = legacy if empty == hosted else hosted
        _seat_file(seats, empty, "{}")
        _seat_file(seats, valid, {"seat": f"valid-{item}", "asOf": "2026-10-20T08:00:00Z"})
        args = ("-Log", "-Item", item, "-Class", "C", "-Recommendation", "x", "-NoPost")
        proc = sb.run(DECISION, *args)
        assert proc.returncode == 0, (proc.stdout, proc.stderr)
        got[item] = next(str(r["seat"]) for r in _list(sb) if str(r["item"]) == item)
    assert got == {"201": "valid-201", "202": "valid-202"}


def test_an_unreadable_record_names_no_seat_rather_than_the_older_one(sb: Sandbox) -> None:
    """A record that exists but cannot be READ might be the newer one, so the older box's record
    is not the seat. A directory where the file should be is an unreadable record on every OS."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    (seats / hosted / f"{SID}.json").mkdir(parents=True)
    _seat_file(seats, legacy, {"seat": "older", "asOf": "2026-10-20T08:00:00Z"})
    proc = sb.run(DECISION, "-Log", "-Kind", "tripwire", "-Note", "x", "-NoPost")
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert _list(sb)[0]["seat"] == ""


def test_a_host_keyed_record_naming_another_host_is_skipped(sb: Sandbox) -> None:
    """The host-keyed box is judged by its `host` too, as lane.ps1 refuses a record at its own key
    that names another machine: a copied or hand-made file is not this seat, however new."""
    hosted, legacy = _box_keys(sb)
    seats = sb.coord / "seats"
    _seat_file(
        seats, hosted, {"seat": "other-pc", "host": "OTHER-PC", "asOf": "2026-10-23T08:00:00Z"}
    )
    _seat_file(seats, legacy, {"seat": "manager", "asOf": "2026-10-20T08:00:00Z"})
    assert _logged_seat(sb) == "manager"


# TEST-NET-1 (RFC 5737): no host answers there, so a probe of it times out or fails.
UNREACHABLE_ROOT = r"\\192.0.2.1\coord"


def test_no_post_never_probes_or_reads_a_network_root(sb: Sandbox) -> None:
    """-NoPost is the tripwire hook's path, and its header promises no network. The probe writes
    coord-root-down.json when the root does not answer, so that file is the instrument. The
    control, a -Log without -NoPost, shows the instrument sees a probe."""
    down = sb.coord / "coord-root-down.json"
    tripwire = ("-Log", "-Kind", "tripwire", "-Note", "x")
    proc = sb.run(DECISION, *tripwire, "-NoPost", MEFOR_COORD_ROOT=UNREACHABLE_ROOT)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert not down.exists(), "-NoPost probed the shared root"
    assert _list(sb)[0]["seat"] == ""
    control = sb.run(DECISION, *tripwire, MEFOR_COORD_ROOT=UNREACHABLE_ROOT)
    assert control.returncode == 0, (control.stdout, control.stderr)
    assert down.exists(), "the control did not probe, so the instrument proves nothing"


def test_the_sandbox_does_not_pass_the_coord_root_or_agent_through(
    sb: Sandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real MEFOR_COORD_ROOT would send a seat test to a real share, and KORUS_AGENT=codex would
    flip it to the Codex box."""
    monkeypatch.setenv("MEFOR_COORD_ROOT", UNREACHABLE_ROOT)
    monkeypatch.setenv("KORUS_AGENT", "codex")
    env = sb.env()
    assert "MEFOR_COORD_ROOT" not in env and "KORUS_AGENT" not in env
    assert sb.env(KORUS_AGENT="codex")["KORUS_AGENT"] == "codex", "an explicit value is kept"


@pytest.mark.parametrize(
    ("args", "needs"),
    [
        pytest.param(("-Log", "-Class", "B", "-Seat", "m"), "Item, Recommendation", id="decision"),
        pytest.param(("-Log", "-Kind", "rating", "-Ref", "x1"), "", id="bad-ref"),
        pytest.param(("-Log", "-Kind", "outcome"), "Outcome, Ref", id="outcome"),
        pytest.param(("-Log", "-Kind", "tripwire"), "Note", id="tripwire"),
        pytest.param((*B_UNREVIEWED, "-Reviewed", "yes"), "", id="reviewed-without-reviewer"),
        pytest.param(
            ("-Log", "-Item", "1", "-Class", "B", "-Seat", "m", "-Recommendation", "x")
            + ("-Predicate", "live=ok\nno-equals"),
            "",
            id="bad-predicate",
        ),
        pytest.param(("-Log", "-List"), "", id="two-modes"),
    ],
)
def test_an_incomplete_record_is_refused_before_anything_is_written(
    sb: Sandbox, args: tuple[str, ...], needs: str
) -> None:
    proc = sb.run(DECISION, *args)
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
    assert needs in proc.stderr
    assert sb.spool() == [] and sb.calls == []


C_DECISION = tuple("C" if a == "B" else a for a in B_DECISION)


def test_tag_is_logged_split_at_newlines_and_deduplicated(sb: Sandbox) -> None:
    tags = "refusal-affected-work\nother-tag\nrefusal-affected-work"
    proc = sb.run(DECISION, *C_DECISION, "-Tag", tags)
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    (row,) = _list(sb)
    assert row["tags"] == ["refusal-affected-work", "other-tag"]


@pytest.mark.parametrize("bad", ["Refusal", "two words", "trailing-", "a--b", "under_score"])
def test_a_malformed_tag_is_refused_before_anything_is_written(sb: Sandbox, bad: str) -> None:
    proc = sb.run(DECISION, *B_DECISION, "-Tag", bad)
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
    assert "is not a tag" in proc.stderr
    assert sb.spool() == [] and sb.calls == []


@pytest.mark.parametrize(
    ("args", "says"),
    [
        ((*B_DECISION, "-Tag", " "), "-Tag was given no tag"),
        (
            ("-Log", "-Kind", "tripwire", "-Note", "n", "-Tag", "refusal-affected-work"),
            "a decision record only",
        ),
        (("-List", "-Tag", "refusal-affected-work"), "a decision record only"),
        # The owner's ruling puts this tag on Class C only (decision.ps1's header, TAGS).
        ((*B_DECISION, "-Tag", "refusal-affected-work"), "a Class C decision only"),
    ],
)
def test_a_tag_that_would_be_dropped_is_refused(
    sb: Sandbox, args: tuple[str, ...], says: str
) -> None:
    proc = sb.run(DECISION, *args)
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
    assert says in proc.stderr
    assert sb.spool() == [] and sb.calls == []


@pytest.mark.parametrize(
    "extra",
    [
        # A misspelt parameter.
        ("-Tags", "refusal-affected-work"),
        # A second value after -Tag, which positional binding once gave to -UsageScript.
        ("-BuildsOn", "d20261026T101500123-a1b2c3", "-Tag", "other-tag", "refusal-affected-work"),
    ],
)
def test_an_argument_that_would_leave_a_record_untagged_is_refused(
    sb: Sandbox, extra: tuple[str, ...]
) -> None:
    proc = sb.run(DECISION, *C_DECISION, *extra)
    # The script's own refusal, exit 2 and its own words, not a localized binder message.
    assert proc.returncode == 2, (proc.stdout, proc.stderr)
    assert "decision.ps1: unknown argument(s)" in proc.stderr
    assert "LOGGED" not in proc.stdout and sb.spool() == [] and sb.calls == []


@pytest.mark.parametrize("extra", ["-Tags x", "-BuildsOn d20261026T101500123-a1b2c3 -Tag a b"])
def test_an_in_process_refusal_never_leaves_an_earlier_no_review_code(
    sb: Sandbox, extra: str
) -> None:
    """The review probe: an in-process -Gate call right after a command that exited 10 (NO-REVIEW)
    must not leave 10 in $LASTEXITCODE. A binder refusal would set none, so the 10 would stand."""
    local = sb.argv(DECISION)[4].replace("'", "''")
    command = (
        "pwsh -NoProfile -Command 'exit 10'; "
        f"& '{local}' -Gate -Item 1 {extra} 2>$null; "
        '"rc=$LASTEXITCODE"'
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        cwd=str(sb.repo),
        env=sb.env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    lines = proc.stdout.strip().splitlines()
    assert lines and lines[-1] == "rc=2", (proc.stdout, proc.stderr)


@pytest.mark.parametrize("bad", ["-T x", "-Class X"])
def test_an_in_process_caller_that_resets_lastexitcode_never_reads_a_binder_failure_as_10(
    sb: Sandbox, bad: str
) -> None:
    """The header's in-process rule (IT FAILS CLOSED): any binder failure, an ambiguous name (-T is
    -Tag or -ThresholdsFile) or a rejected value, leaves an earlier 10 in place; a caller that sets
    $global:LASTEXITCODE = 1 before the call reads 1 instead. The first line is the hazard's own
    control, so the test fails if the binder ever starts setting an exit code."""
    local = sb.argv(DECISION)[4].replace("'", "''")
    command = (
        "$global:LASTEXITCODE = 10; "
        f"& '{local}' -Gate -Item 1 {bad} 2>$null; "
        '"without=$LASTEXITCODE"; '
        "$global:LASTEXITCODE = 1; "
        f"& '{local}' -Gate -Item 1 {bad} 2>$null; "
        '"with=$LASTEXITCODE"'
    )
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", command],
        cwd=str(sb.repo),
        env=sb.env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    lines = proc.stdout.strip().splitlines()
    assert lines[-2:] == ["without=10", "with=1"], (proc.stdout, proc.stderr)


def test_a_common_parameter_still_binds(sb: Sandbox) -> None:
    proc = sb.run(DECISION, *C_DECISION, "-ErrorAction", "Stop", "-Tag", "refusal-affected-work")
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert _list(sb)[0]["tags"] == ["refusal-affected-work"]


def test_an_outcome_record_refers_to_a_decision(sb: Sandbox) -> None:
    did = _logged_id(sb.run(DECISION, *B_DECISION).stdout)
    args = ("-Log", "-Kind", "outcome", "-Ref", did, "-Outcome", "reversed", "-Seat", "manager")
    assert sb.run(DECISION, *args).returncode == 0
    outcome = next(r for r in _list(sb) if r["kind"] == "outcome")
    assert outcome["ref"] == did and outcome["outcome"] == "reversed"


# BACKLOG #7555: on a host whose OutputEncoding setter throws IOException, Invoke-DecisionGh threw.
# A stub stands in for System.Console, so the real console's code page is never set by these tests.
# A gh.ps1 stub first on PATH prints the prompt variable gh saw and exits 3, so the tests also prove
# gh still ran under GH_PROMPT_DISABLED=1 and that its failure still comes back as its own code.

_DECISIONLOG = COORD / "_decisionlog.ps1"


def _throwing_console(exception: str) -> str:
    """A pwsh prelude pointing the ``Console`` accelerator at a stub whose setter throws."""
    return (
        "Add-Type -TypeDefinition @'\n"
        "public static class MeforDecisionThrowingConsole {\n"
        "    public static int SetAttempts;\n"
        "    public static System.Text.Encoding OutputEncoding {\n"
        "        get { return System.Console.OutputEncoding; }\n"
        f'        set {{ SetAttempts++; throw new {exception}("The handle is invalid."); }}\n'
        "    }\n"
        "    public static System.IO.TextWriter Out { get { return System.Console.Out; } }\n"
        "    public static System.IO.TextWriter Error { get { return System.Console.Error; } }\n"
        "}\n"
        "'@\n"
        "[psobject].Assembly.GetType('System.Management.Automation.TypeAccelerators')"
        "::Add('Console', [MeforDecisionThrowingConsole])\n"
    )


_SET_ATTEMPTS = (
    '[System.Console]::Out.WriteLine("SETS=$([MeforDecisionThrowingConsole]::SetAttempts)")\n'
)


def _run_decision_gh(tmp_path: Path, prelude: str, epilogue: str) -> dict[str, str]:
    """Dot-source the library, call Invoke-DecisionGh against the stub, and read KEY=value lines."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "gh.ps1").write_text(
        '"SAW=$env:GH_PROMPT_DISABLED"; exit 3\n',
        encoding="utf-8",
    )
    lib = "'" + str(_DECISIONLOG).replace("'", "''") + "'"
    out_line = "[System.Console]::Out.WriteLine"
    script = (
        prelude
        + f". {lib}\n"
        + "try { $r = Invoke-DecisionGh @('api', 'x')\n"
        + f'  {out_line}("CODE=$($r.Code)"); {out_line}("GHOUT=$($r.Out)") }}\n'
        + f'catch {{ {out_line}("THREW=$($_.Exception.Message)") }}\n'
        + epilogue
    )
    env = dict(os.environ)
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=tmp_path,
        env=env,
        timeout=GUARDED_TIMEOUT_S,
    )
    got: dict[str, str] = {"_raw": proc.stdout + proc.stderr}
    for line in proc.stdout.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            got[key.strip()] = value.strip()
    return got


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_invoke_decision_gh_does_not_throw_when_the_encoding_setter_refuses(
    tmp_path: Path,
) -> None:
    got = _run_decision_gh(tmp_path, _throwing_console("System.IO.IOException"), _SET_ATTEMPTS)
    assert "THREW" not in got, got["_raw"]
    # gh itself ran with prompts disabled, and its failure came back as its own code.
    assert got.get("CODE") == "3" and got.get("GHOUT") == "SAW=1", got["_raw"]
    # The control: the setter was reached, so the refusal path really ran.
    assert got.get("SETS") == "1", got["_raw"]


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_invoke_decision_gh_still_throws_a_console_error_that_is_not_io(tmp_path: Path) -> None:
    """The negative control: only an IOException from the setter is caught."""
    prelude = _throwing_console("System.InvalidOperationException")
    got = _run_decision_gh(tmp_path, prelude, _SET_ATTEMPTS)
    assert "THREW" in got and "CODE" not in got, got["_raw"]
    assert got.get("SETS") == "1", got["_raw"]
