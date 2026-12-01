# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""scripts/coord/digest.ps1: the owner's daily digest, blind sample and calibration (ADR 0211).

The fake vault (tests/_fake_gh.py) is seeded directly with comments in decision.ps1's format, so
a test can hold sixty rated decisions without sixty script launches; the end-to-end test logs
through decision.ps1 itself, which holds the two formats to one.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import UTC, date, datetime, timedelta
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
    no_host_usage,
    seed_vault,
    utc_day_now,
    utc_day_with_room,
    with_default,
    write_fake_usage,
)

DIGEST = COORD / "digest.ps1"
DECISION = COORD / "decision.ps1"
# A fixed day, which digest() passes as -Day unless a test names its own, so the seeded records
# and the digested day never read the wall clock: a run that crosses UTC midnight would otherwise
# seed one day and have digest.ps1 default to the next. A record decision.ps1 mints itself, a
# -Rate rating included, is still dated by the wall clock, and lands in that day's issue; a test
# that digests one names its day from utc_day_with_room().
TODAY_DATE = date(2026, 6, 15)
TODAY = TODAY_DATE.isoformat()


def days_before(n: int) -> str:
    return (TODAY_DATE - timedelta(days=n)).isoformat()


pytestmark = pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not on PATH")


@pytest.fixture
def sb(tmp_path: Path) -> Sandbox:
    s = make_sandbox(tmp_path)
    s.set_state(variables={"MEFOR_AFK_KILL": "off"})
    # The cost rung reads this, never the host account's own usage files.
    write_fake_usage(tmp_path / "usage.ps1", {"state": "UNKNOWN", "reason": "test"}, code=20)
    # The digest joins seat aliases through the roster and flags it missing, as a checkout has it.
    roster = s.repo / "docs" / "roles"
    roster.mkdir(parents=True)
    shutil.copy2(ROOT / "docs" / "roles" / "seats.json", roster / "seats.json")
    return s


_SEQ = [0]


def rec(kind: str = "decision", day: str = TODAY, **fields: Any) -> dict[str, Any]:
    _SEQ[0] += 1
    n = _SEQ[0]
    base: dict[str, Any] = {
        "v": 1,
        "id": f"d{day.replace('-', '')}T1200{n % 100000:05d}-{n % 0xFFFFFF:06x}",
        "ts": f"{day}T12:00:00.{n:07d}Z",
        "kind": kind,
        "item": "",
        "seat": "manager",
        "session": "s1",
        "class": "B",
        "predicates": [],
        "recommendation": "",
        "alternatives": ["the other way"],
        "undo": "",
        "confidence": None,
        "reviewed": "no",
        "reviewedBy": "",
        "outcome": "pending",
        "ref": "",
        "rating": "",
        "note": "",
    }
    base.update(fields)
    return base


def digest(sb: Sandbox, *args: str, code: int = 0) -> str:
    proc = sb.run(DIGEST, *no_host_usage(sb, with_default(args, "-Day", TODAY)))
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    return proc.stdout


def blind_order(r: dict[str, Any]) -> list[str]:
    opts = list(dict.fromkeys([r["recommendation"], *r["alternatives"]]))

    def key(o: str) -> str:
        return hashlib.sha256(f"{r['id']}|{o}".encode()).hexdigest().upper()

    return sorted(opts, key=key)


def ratings(sb: Sandbox) -> list[dict[str, Any]]:
    out = []
    for issue in sb.issues():
        for c in issue["comments"]:
            body = c["body"]
            r = json.loads(body[body.index("```json") + 7 : body.rindex("```")])
            if r["kind"] == "rating":
                out.append(r)
    return out


def test_the_digest_has_every_section_and_is_written_privately(sb: Sandbox) -> None:
    seed_vault(
        sb,
        [
            rec(item="1", **{"class": "A"}),
            rec(item="2", recommendation="do b"),
            rec(item="3", **{"class": "C"}, recommendation="sign it?", alternatives=["wait"]),
            rec(item="4", **{"class": "D"}, recommendation="pwsh -File x.ps1 -Fix"),
            rec("tripwire", note="Bash command carried: git reset --hard", **{"class": "C"}),
        ],
    )
    out = digest(sb, "-Sample", "0")
    for heading in (
        "## Decisions by class",
        "## Your blind sample",
        "## Reversals and tripwire hits",
        "## Refusal-affected work",
        "## Class C questions for you, bundled",
        "## Spend",
        "## Collisions",
        "## Class D commands",
        "## Calibration, per seat and class",
    ):
        assert heading in out, heading
    assert "Kill switch: **OFF**" in out
    assert "| B | 1 |" in out and "| C | 1 |" in out and "| D | 1 |" in out
    assert "recommends **sign it?**" in out and "alternatives: wait" in out
    assert "`pwsh -File x.ps1 -Fix`" in out
    assert "git reset --hard" in out
    assert "Designed, not built." in out
    written = sb.coord / "digests" / f"{TODAY}.md"
    assert written.is_file() and f"WROTE {written}" in out


def test_the_blind_sample_hides_the_recommendation(sb: Sandbox) -> None:
    sampled = rec(
        item="9",
        recommendation="merge the two rows",
        alternatives=["keep them apart", "file a third row"],
        confidence=90,
        undo="split them again",
        predicates=[{"name": "live", "evidence": "read the ledger"}],
    )
    seed_vault(sb, [sampled])
    out = digest(sb, "-Sample", "1")
    section = out[out.index("## Your blind sample") : out.index("## Reversals")]
    shown = [ln.split(". ", 1)[1] for ln in section.splitlines() if ln[:2] in {"1.", "2.", "3."}]
    assert shown == blind_order(sampled)
    assert (
        "Recommended" not in out and "split them again" not in out and "confidence" not in section
    )
    assert "checked live: read the ledger" in section
    listing = out[out.index("## Decisions by class") : out.index("## Your blind sample")]
    assert "merge the two rows" not in listing and "(in your blind sample below)" in listing


def _drawn(sb: Sandbox) -> list[str]:
    drawn: list[str] = json.loads(
        (sb.coord / "digests" / f"{TODAY}.sample.json").read_text("utf-8")
    )
    return drawn


def test_a_saved_draw_is_kept_and_topped_up_never_redrawn(sb: Sandbox) -> None:
    seed_vault(sb, [rec(item=str(i), recommendation=f"r{i}") for i in range(8)])
    first = digest(sb, "-Sample", "3")
    picked = _drawn(sb)
    assert len(picked) == 3 and first.count("### `d") == 3
    assert digest(sb, "-Sample", "3").count("### `d") == 3 and _drawn(sb) == picked
    again = digest(sb)
    assert _drawn(sb)[:3] == picked and len(_drawn(sb)) == 5
    assert again.count("### `d") == 5


def test_an_early_empty_draw_does_not_freeze_the_days_sample(sb: Sandbox) -> None:
    """A digest run before any Class B decision is logged must not leave the day unsampled."""
    digest(sb)
    assert _drawn(sb) == []
    seed_vault(sb, [rec(item=str(i), recommendation=f"r{i}") for i in range(4)])
    assert digest(sb).count("### `d") == 4


def test_the_default_draw_is_five_or_ten_percent(sb: Sandbox) -> None:
    seed_vault(sb, [rec(item=str(i), recommendation=f"r{i}") for i in range(60)])
    assert digest(sb).count("### `d") == 6


@pytest.mark.parametrize("pick_recommended", [True, False])
def test_rate_by_option_number_compares_with_the_hidden_recommendation(
    sb: Sandbox, pick_recommended: bool
) -> None:
    r = rec(item="5", recommendation="yes", alternatives=["no", "later"])
    seed_vault(sb, [r])
    order = blind_order(r)
    n = order.index("yes") + 1 if pick_recommended else order.index("no") + 1
    digest(sb)
    proc = sb.run(DIGEST, "-Rate", r["id"], str(n))
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    (rating,) = ratings(sb)
    assert rating["ref"] == r["id"] and rating["seat"] == "owner"
    assert rating["rating"] == ("agree" if pick_recommended else "disagree")
    assert f"picked option {n}" in rating["note"]


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_rate_takes_agree_or_disagree_and_drops_a_rated_decision_from_the_pool(
    sb: Sandbox,
) -> None:
    # decision.ps1 dates the rating by the wall clock, and a digest reads no rating after its day,
    # so this test's day is the real one, with room left in it for every run below.
    day = utc_day_with_room()
    r = rec(day=day, item="5", recommendation="yes", alternatives=["no"])
    seed_vault(sb, [r])
    digest(sb, "-Day", day)
    assert sb.run(DIGEST, "-Rate", r["id"], "disagree").returncode == 0
    assert [x["rating"] for x in ratings(sb)] == ["disagree"]
    assert "No unrated Class B decision today." in digest(sb, "-Day", day, "-Sample", "5")


@pytest.mark.parametrize(
    ("make", "verdict", "code"),
    [
        pytest.param(lambda: rec(**{"class": "C"}, recommendation="x"), "agree", 2, id="class-c"),
        pytest.param(lambda: rec(recommendation="x"), "maybe", 2, id="bad-verdict"),
        pytest.param(lambda: rec(recommendation="x"), "7", 2, id="no-such-option"),
    ],
)
def test_rate_refuses_what_it_cannot_record(
    sb: Sandbox, make: Any, verdict: str, code: int
) -> None:
    r = make()
    seed_vault(sb, [r])
    digest(sb)
    proc = sb.run(DIGEST, "-Rate", r["id"], verdict)
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    assert ratings(sb) == []


def test_rate_refuses_a_decision_that_was_not_drawn_blind(sb: Sandbox) -> None:
    """Its recommendation was in the day's list, so a rating of it is not blind."""
    drawn, seen = rec(recommendation="a"), rec(recommendation="b")
    seed_vault(sb, [drawn])
    digest(sb, "-Sample", "1")
    seed_vault(sb, [seen])
    digest(sb, "-Sample", "1")
    proc = sb.run(DIGEST, "-Rate", seen["id"], "agree")
    assert proc.returncode == 2 and "was not in the" in proc.stderr
    assert ratings(sb) == []


def test_rate_refuses_an_id_that_is_not_in_the_log(sb: Sandbox) -> None:
    proc = sb.run(DIGEST, "-Rate", f"d{TODAY.replace('-', '')}T120000000-abcdef", "agree")
    assert proc.returncode == 2 and "is not in the log" in proc.stderr


def _calibration_row(out: str, seat: str, klass: str) -> list[str]:
    for ln in out.splitlines():
        cells = [c.strip() for c in ln.strip("|").split("|")]
        if cells[:2] == [seat, klass]:
            return cells
    raise AssertionError(f"no calibration row for {seat}/{klass}:\n{out}")


def _rated(count: int, disagree_first: int) -> list[dict[str, Any]]:
    """`count` Class B decisions over the last 20 days, each rated, the oldest ratings disagreeing."""
    decided = [rec(day=days_before(20 - i % 20), recommendation="r") for i in range(count)]
    rated = [
        rec(
            "rating",
            seat="owner",
            ref=d["id"],
            rating="disagree" if i < disagree_first else "agree",
        )
        for i, d in enumerate(decided)
    ]
    return decided + rated


@pytest.mark.parametrize(
    ("disagree", "status"),
    [(3, "calibrated"), (4, "BREACH: review path, 0/60 fresh samples")],
)
def test_sixty_rated_samples_calibrate_at_three_disagreements_or_fewer(
    sb: Sandbox, disagree: int, status: str
) -> None:
    seed_vault(sb, _rated(60, disagree))
    cells = _calibration_row(digest(sb, "-Sample", "0"), "manager", "B")
    assert cells[2:5] == ["60", str(disagree), status]


@pytest.mark.parametrize(
    ("count", "status"),
    [(61, "BREACH: review path, 1/60 fresh samples"), (120, "calibrated")],
)
def test_after_a_breach_sixty_fresh_samples_must_pass(sb: Sandbox, count: int, status: str) -> None:
    """One agreement that pushes the fourth disagreement out of the window is not 60 fresh."""
    seed_vault(sb, _rated(count, 4))
    cells = _calibration_row(digest(sb, "-Sample", "0", "-Window", "60"), "manager", "B")
    assert cells[4] == status


def test_under_sixty_samples_stay_on_the_review_path(sb: Sandbox) -> None:
    decided = [rec(recommendation="r") for _ in range(10)]
    seed_vault(
        sb, decided + [rec("rating", seat="owner", ref=d["id"], rating="agree") for d in decided]
    )
    cells = _calibration_row(digest(sb, "-Sample", "0"), "manager", "B")
    assert cells[4] == "review path, 10/60 samples"


def test_the_fourteen_day_reversal_rate_breaches_above_five_percent(sb: Sandbox) -> None:
    old = days_before(30)
    recent = [rec(seat="lander", recommendation="r") for _ in range(10)]
    stale = [rec(day=old, seat="lander", recommendation="r") for _ in range(10)]
    reversed_ = [
        rec("outcome", seat="lander", ref=d["id"], outcome="reversed", note="reverted in PR 9")
        for d in (recent[0], stale[0], stale[1])
    ]
    seed_vault(sb, recent + stale + reversed_)
    out = digest(sb, "-Sample", "0")
    cells = _calibration_row(out, "lander", "B")
    assert cells[5:8] == ["10", "1", "10.0% BREACH"]
    assert f"reversal of `{recent[0]['id']}`" in out


def test_two_sessions_on_one_item_is_a_collision(sb: Sandbox) -> None:
    seed_vault(
        sb,
        [
            rec(item="42", session="s1", recommendation="a"),
            rec(item="42", session="s2", seat="builder", recommendation="b"),
            rec(item="43", session="s1", recommendation="c"),
        ],
    )
    out = digest(sb, "-Sample", "0")
    section = out[out.index("## Collisions") : out.index("## Class D")]
    assert "item 42" in section and "item 43" not in section


def test_a_decision_with_one_option_is_never_drawn(sb: Sandbox) -> None:
    """Its only option would be the recommendation, so a rating of it could not be blind."""
    seed_vault(
        sb, [rec(recommendation="go", alternatives=[]), rec(recommendation="x", alternatives=["x"])]
    )
    assert "No unrated Class B decision today." in digest(sb)


def test_a_reversal_of_an_earlier_days_unrated_sample_stays_hidden(sb: Sandbox) -> None:
    yesterday = days_before(1)
    drawn = rec(day=yesterday, recommendation="a")
    seed_vault(sb, [drawn])
    digest(sb, "-Day", yesterday)
    seed_vault(
        sb, [rec("outcome", seat="lander", ref=drawn["id"], outcome="reversed", note="PR 9")]
    )
    out = digest(sb)
    assert "shown once you rate it" in out and drawn["id"] not in out


def test_with_no_day_the_digest_is_for_the_utc_day_it_runs(sb: Sandbox) -> None:
    """Read either side of the run, so a run that crosses UTC midnight still passes."""
    before = utc_day_now()
    proc = sb.run(DIGEST, *no_host_usage(sb, ("-Sample", "0")))
    after = utc_day_now()
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    (day,) = [d for d in {before, after} if f"# AFK-autonomy digest, {d} (UTC)" in proc.stdout]
    assert (sb.coord / "digests" / f"{day}.md").is_file()


def test_an_impossible_day_is_refused(sb: Sandbox) -> None:
    proc = sb.run(DIGEST, "-Day", "2026-02-30")
    assert proc.returncode == 2 and "real date" in proc.stderr


def test_an_unread_vault_marks_the_digest_incomplete(sb: Sandbox) -> None:
    seed_vault(sb, [rec(recommendation="r")])
    sb.set_state(fail=True)
    out = digest(sb, code=4)
    assert "INCOMPLETE" in out and "Kill switch: **ON**" in out


def _rec_at(when: datetime, kind: str = "decision", **fields: Any) -> dict[str, Any]:
    """A record whose id carries ``when``, as decision.ps1 would mint it at that instant."""
    r = rec(kind, day=when.date().isoformat(), **fields)
    r["id"] = f"d{when:%Y%m%dT%H%M%S}{when.microsecond // 1000:03d}-{_SEQ[0] % 0xFFFFFF:06x}"
    r["ts"] = f"{when:%Y-%m-%dT%H:%M:%S}.{when.microsecond // 1000:03d}Z"
    return r


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_end_to_end_reversals_of_decisions_logged_under_an_alias_are_charged_to_its_seat(
    sb: Sandbox,
) -> None:
    """BACKLOG #5597 step 1: decisions LOGGED through decision.ps1 under `mgr`, then reversed, are
    charged to the manager's budget and rate in the digest, as the gate reads them, while `mgr`
    keeps its own row. The builder's reversed decision is the control: a digest pooling every seat
    would charge it to manager too. Only the alias's decisions are logged through the script
    (reviewed, so no gate runs); the rest are seeded, to keep the launches few. Each seeded
    reversal is dated after its decision and not in the future, whatever the time of day."""
    day = utc_day_with_room()
    dids: list[str] = []
    for item in ("1", "2"):
        args = ("-Log", "-Item", item, "-Class", "B", "-Seat", "mgr", "-Recommendation", "go")
        logged = sb.run(DECISION, *args, "-Reviewed", "yes", "-ReviewedBy", "a reviewer")
        assert logged.returncode == 0, logged.stderr
        word, did = logged.stdout.split()[:2]
        assert word == "LOGGED", logged.stdout
        assert id_day(did) == day, "the id is not dated on the UTC day it was logged"
        dids.append(did)
    # After both logged decisions, so a reversal never predates the decision it reverses.
    now = datetime.now(UTC)
    own = _rec_at(now - timedelta(seconds=2), seat="manager", item="3")
    other = _rec_at(now - timedelta(seconds=2), seat="builder", item="4")
    reversed_ = [
        _rec_at(now, "outcome", seat="lander", ref=ref, outcome="reversed")
        for ref in (*dids, other["id"])
    ]
    seed_vault(sb, [own, other, *reversed_])
    out = digest(sb, "-Day", day, "-Sample", "0")
    assert "| manager | B | 0 | 0 | review path, 0/60 samples | 3 | 2 | 66.7% BREACH |" in out, out
    assert "| mgr | B | 0 | 0 | review path, 0/60 samples | 2 | 2 | 100.0% BREACH |" in out, out
    assert "| builder | B | 0 | 0 | review path, 0/60 samples | 1 | 1 | 100.0% BREACH |" in out, out
    assert "| manager | 2 of 2 in the trailing 24 hours; CLOSED" in out, out
    assert "| builder | 1 of 2 in the trailing 24 hours; open" in out, out


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_end_to_end_a_logged_decision_is_sampled_and_rated(sb: Sandbox) -> None:
    """The owner's flow: log now, run the digest with no -Day, rate what it drew."""
    day = utc_day_with_room()
    args = ("-Log", "-Item", "7", "-Class", "B", "-Seat", "manager", "-Recommendation", "go")
    logged = sb.run(DECISION, *no_host_usage(sb, (*args, "-Alternative", "stop")))
    # Unreviewed and uncalibrated: the gate answers REVIEW (11), and the record is still logged.
    assert logged.returncode == 11, logged.stderr
    did = logged.stdout.split()[1]
    assert id_day(did) == day, "the id is not dated on the UTC day it was logged"
    proc = sb.run(DIGEST, *no_host_usage(sb, ("-Sample", "1")))
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    assert f"### `{did}`" in proc.stdout
    assert sb.run(DIGEST, "-Rate", did, "agree").returncode == 0
    assert [r["ref"] for r in ratings(sb)] == [did]


# --- Refusal-affected work (decision.ps1's header, TAGS, cites the rule) -----------------------
#
# Lander holds on PR 3508 at 2166a4553b1 through b1ba2ca5e72: every decision with the word is
# listed in one form, with no outcome, undo, reason or link hint; other records with it are only
# counted; the section never says when it is safe to open a log record.

REFUSAL = "## Refusal-affected work"
INTRO = "Decisions whose tags or note contain the word `refusal-affected-work`"
ALWAYS = (
    "Log records can show blind-sample choices you have not rated, from this day or another. "
    "This section does not say when it is safe to open one."
)
REFUSAL_NONE = (
    "None: no record this digest searched in the window has the word `refusal-affected-work` in "
    "its tags or note. It does not cover records it could not read or parse, or copies replaced "
    "by another record with the same id."
)
REFUSAL_UNREAD = "The log was not fully read (INCOMPLETE above), so a tagged record may be missing from this list."
NOT_SHOWN = "outcome and undo are not shown in this section"
TAG = "refusal-affected-work"
C: dict[str, Any] = {"class": "C"}
# Wording no line of the section may carry: it must never tell the owner to check, open or finish
# anything, or say when opening a record is safe.
ADVICE = ("check this record", "check the decision", "finish your", "only after", "before you open")


def intro(day: str) -> str:
    """The section's whole intro line, for the default 60-day window ending `day`."""
    return (
        f"{INTRO}, in the 60 days ending {day}, are listed below. Other records with it are only "
        "counted. A record that only mentions the word also matches (the rule is cited in "
        "`scripts/coord/decision.ps1`, TAGS)."
    )


def refusal_section(out: str, day: str = TODAY) -> list[str]:
    """Every line of the section after its heading, intro and the always-printed line, up to the
    next heading. Every digest run through it proves the whole intro, then that line right after
    it and a blank line after that, which the raw output is checked for since blank lines are
    dropped below."""
    assert out.count(REFUSAL) == 1, out
    body = out.split(REFUSAL, 1)[1].split("\n## ", 1)[0]
    assert f"\n{ALWAYS}\n\n" in body, body
    lines = [ln for ln in body.splitlines() if ln.strip()]
    assert lines[0] == intro(day), lines
    assert lines[1] == ALWAYS, lines
    text = "\n".join(lines).lower()
    for advice in ADVICE:
        assert advice not in text, advice
    return lines[2:]


def warn(value: str) -> str:
    return (
        f'[class "{value}": the stored value is not exactly the string C or c; this record may '
        "only mention the word]"
    )


def line(r: dict[str, Any], warning: str = "", flag: str = "") -> str:
    """The one form every decision with the word takes."""
    return (
        f"- `{r['id']}` decision, seat {r['seat']}, item {r['item']}"
        f"{' ' + warning if warning else ''}{flag}: {NOT_SHOWN}"
    )


def listed(*records: dict[str, Any]) -> list[str]:
    """One line per decision, as the section prints them."""
    return [line(r) for r in records]


def counted(n: int) -> str:
    return (
        f"{n} other record(s) with the word are not listed, because their kind is not "
        "`decision`. They may be mentions, or decisions with a missing or wrong kind."
    )


# The forms that match, in `tags` and in the note. Only a letter, digit, hyphen or underscore next
# to the word stops a match (the pattern's own set); anything else beside it does not.
MATCHING: list[Any] = [
    f"other {TAG}",
    f"other\t{TAG}",
    f"other\u00a0{TAG}",
    f"other,{TAG}",
    f"other;{TAG}",
    f"other\n{TAG}",
    f'"{TAG}"',
    f"[{TAG}]",
    f"`{TAG}`",
    f"not {TAG}",
    "Refusal-Affected-Work",
    ["other", ["x", [TAG]]],
    {"list": ["other", TAG]},
    {"outer": {"inner": TAG}},
    {TAG: "a property name"},
    [None, 3, True, TAG],
]
NOT_MATCHING: list[Any] = [
    f"{TAG}-extra",
    f"x_{TAG}",
    f"{TAG}_followup",
    f"a{TAG}",
    f"{TAG}a",
    f"1{TAG}",
    f"{TAG}1",
    f"-{TAG}",
    {"list": [f"{TAG}-extra"]},
]


def test_refusal_affected_work_matches_the_word_anywhere_in_tags_and_note(sb: Sandbox) -> None:
    """One search for both fields: every string, number or boolean inside them, through nested
    lists and objects, property names included, matched for the bare word, ignoring case."""
    in_tags = [rec(item=f"t{n}", tags=[form], **C) for n, form in enumerate(MATCHING)]
    as_tags = [rec(item=f"s{n}", tags=form, **C) for n, form in enumerate(MATCHING)]
    in_note = [rec(item=f"n{n}", note=form, **C) for n, form in enumerate(MATCHING)]
    rejected = [
        rec(item=f"r{n}", tags=[form], note=form, **C) for n, form in enumerate(NOT_MATCHING)
    ]
    seed_vault(sb, [*in_tags, *as_tags, *in_note, *rejected])
    assert refusal_section(digest(sb, "-Sample", "0")) == listed(*in_tags, *as_tags, *in_note)


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_the_tag_search_reads_a_dictionarys_keys_and_values_and_ends(sb: Sandbox) -> None:
    """A dictionary cannot come from JSON, so the function is called directly, under strict mode:
    the word as a key or a value matches in tags and note, also in a dictionary with a key named
    Keys, Values or GetEnumerator (the word in a different entry each time); a longer word does
    not; and a dictionary, a list or an object that holds itself ends rather than hangs."""
    lib = sb.repo / "scripts" / "coord" / "_decisionlog.ps1"
    path = str(lib).replace("'", "''")
    command = (
        "Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'; "
        f". '{path}'; "
        "function T($tags, $note) { Test-DecisionTagged ([pscustomobject]@{ tags = $tags; note = $note }) "
        f"'{TAG}' }}; "
        f"$key = @{{ '{TAG}' = 'x' }}; $value = @{{ k = 'other {TAG}' }}; $longer = @{{ k = '{TAG}-extra' }}; "
        "$named = foreach ($n in 'Keys', 'Values', 'GetEnumerator') { "
        f"$k = @{{ $n = 'x'; '{TAG}' = 'y' }}; $v = @{{ $n = 'x'; other = '{TAG}' }}; "
        "\"$n-key=$(T $k '') $n-value=$(T $v '') $n-note=$(T $null $k)\" }; "
        "$self = @{ k = 'x' }; $self['me'] = $self; "
        "$list = [System.Collections.Generic.List[object]]::new(); $list.Add('x'); $list.Add($list); "
        "$obj = [pscustomobject]@{ k = 'x' }; $obj | Add-Member -NotePropertyName me -NotePropertyValue $obj; "
        "\"key=$(T $key '') value=$(T $value '') note=$(T $null $value) "
        "longer=$(T $longer $longer) self=$(T $self $self) list=$(T $list $list) obj=$(T $obj $obj) "
        "$($named -join ' ')\""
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
    named = " ".join(
        f"{n}-key=True {n}-value=True {n}-note=True" for n in ("Keys", "Values", "GetEnumerator")
    )
    expected = "key=True value=True note=True longer=False self=False list=False obj=False " + named
    assert lines and lines[-1] == expected, (proc.stdout, proc.stderr)


def test_refusal_affected_work_reads_the_window_and_skips_untagged_records(sb: Sandbox) -> None:
    first = rec(day=days_before(59), item="4101", tags=["other", TAG], **C)
    outside = rec(day=days_before(60), item="4104", tags=[TAG], **C)
    untagged = rec(item="4102", tags=["other"], **C)
    old_schema = rec(item="4103", **C)  # no `tags` field at all
    seed_vault(sb, [first, outside, untagged, old_schema])
    assert refusal_section(digest(sb, "-Sample", "0")) == listed(first)


def test_refusal_affected_work_lists_every_decision_the_same_way(sb: Sandbox) -> None:
    """Linked to a blind decision, unlinked, or linked to a record the digest cannot read: the
    same form, with no outcome, undo, reason or link hint."""
    blind = rec(item="8", recommendation="go", undo="blind-undo")
    plain = rec(item="1", undo="u-plain", tags=[TAG], **C)
    answer = rec("outcome", item="1", ref=plain["id"], outcome="answered-secret", **C)
    linked = rec(item="2", undo="u-linked", buildsOn=[blind["id"]], tags=[TAG], **C)
    unread_ref = f"d{days_before(3).replace('-', '')}T120000000-abcdef"
    unread = rec(item="3", undo="u-unread", ref=unread_ref, tags=[TAG], **C)
    seed_vault(sb, [blind, plain, answer, linked, unread])
    assert refusal_section(digest(sb, "-Sample", "0")) == listed(plain, linked, unread)


def test_refusal_affected_work_keeps_the_form_for_a_decision_linked_to_a_drawn_one(
    sb: Sandbox,
) -> None:
    """The linked Class B decision is drawn into the blind sample; the tagged Class C decision
    that links to it keeps the fixed form, and the section carries none of the test records'
    outcomes, undos, links or a reason."""
    blind = rec(item="8", recommendation="go", undo="blind-undo")
    linked = rec(
        item="2", undo="u-linked", ref=blind["id"], buildsOn=[blind["id"]], tags=[TAG], **C
    )
    answer = rec("outcome", item="2", ref=linked["id"], outcome="answered-secret", **C)
    seed_vault(sb, [blind, linked, answer])
    out = digest(sb, "-Sample", "1")
    assert f"### `{blind['id']}`" in out, "the linked Class B decision was not drawn"
    lines = refusal_section(out)
    assert lines == listed(linked), lines
    text = "\n".join(lines)
    for leak in (blind["id"], "blind-undo", "u-linked", "answered-secret", "may still", "linked"):
        assert leak not in text, leak


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_refusal_affected_work_never_says_when_to_open_an_earlier_days_drawn_record(
    sb: Sandbox,
) -> None:
    """An unrated Class B decision drawn on an EARLIER day that mentions the word: both that
    day's digest and today's list it under the always-printed line, with the class warning, and
    never tell the owner to check, open or finish anything (refusal_section checks that wording
    on every run)."""
    earlier = days_before(1)
    drawn = rec(day=earlier, item="8", recommendation="go", note=f"mentions {TAG}")
    seed_vault(sb, [drawn])
    first = digest(sb, "-Day", earlier, "-Sample", "1")
    assert f"### `{drawn['id']}`" in first, "not drawn"
    assert refusal_section(first, earlier) == [line(drawn, warn("B"))]
    out = digest(sb, "-Sample", "0")
    assert refusal_section(out) == [line(drawn, warn("B"))]


def test_refusal_affected_work_counts_other_records_with_the_word(sb: Sandbox) -> None:
    blind = rec(item="8", recommendation="go")
    reversal = rec(
        "outcome", item="81", ref=blind["id"], outcome="reversed", seat="lander", tags=[TAG]
    )
    loose = rec("outcome", item="82", outcome="done", seat="lander", tags=[TAG], **C)
    trip = rec("tripwire", item="83", note=f"{TAG}: git push", seat="lander", **C)
    decided = rec(item="1", tags=[TAG], **C)
    seed_vault(sb, [blind, reversal, loose, trip, decided])
    assert refusal_section(digest(sb, "-Sample", "0")) == [*listed(decided), counted(3)]


def test_refusal_affected_work_counts_others_alone_without_the_none_line(sb: Sandbox) -> None:
    """Only other matches: the always-printed line, then the count."""
    seed_vault(sb, [rec("outcome", item="5", outcome="done", tags=[TAG], **C)])
    assert refusal_section(digest(sb, "-Sample", "0")) == [counted(1)]


def test_refusal_affected_work_prints_none_when_nothing_has_the_word(sb: Sandbox) -> None:
    seed_vault(sb, [rec(item="1", tags=["other"]), rec(item="2")])
    assert refusal_section(digest(sb, "-Sample", "0")) == [REFUSAL_NONE]


def test_refusal_affected_work_shows_with_the_kill_switch_on(sb: Sandbox) -> None:
    sb.set_state(variables={"MEFOR_AFK_KILL": "on"})
    tagged = rec(item="7", undo="revert it", tags=[TAG], **C)
    seed_vault(sb, [tagged])
    out = digest(sb, "-Sample", "0")
    assert "Kill switch: **ON**" in out
    assert refusal_section(out) == listed(tagged)


def test_refusal_affected_work_warns_on_any_class_but_c(sb: Sandbox) -> None:
    """No warning for the string `C` or `c`. The comparison is ordinal and untrimmed, so a padded
    `C`, a `C` with a character a culture comparison can ignore, and a list holding `C` are all
    warned about. One warning form for any other class, showing the value as text with
    surrounding spaces trimmed (a list holding `C` shows as `C`); values longer than 40
    characters are shortened, and no class shows as `(none)`. `c` would fail a case-sensitive
    comparison."""
    quiet = [rec(item=str(n), tags=[TAG], **{"class": v}) for n, v in enumerate(("C", "c"))]
    loud_cases: list[tuple[Any, str]] = [
        ("C\u200b", "C\u200b"),
        ("C\u00ad", "C\u00ad"),
        ("C\u0000", "C\u0000"),
        (["C"], "C"),
        (" C ", "C"),
        ("Class C", "Class C"),
        ("B", "B"),
        (" Class B ", "Class B"),
        ("", "(none)"),
        ("X" * 45, "X" * 37 + "..."),
    ]
    loud = [rec(item=str(n), tags=[TAG], **{"class": v}) for n, (v, _) in enumerate(loud_cases, 10)]
    seed_vault(sb, [*quiet, *loud])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        *(line(r) for r in quiet),
        *(line(r, warn(shown)) for r, (_, shown) in zip(loud, loud_cases, strict=True)),
    ]


def test_refusal_affected_work_keeps_one_line_per_record(sb: Sandbox) -> None:
    forged = rec(item="5", seat=f"a\n{REFUSAL_NONE}", tags=[TAG], **C)
    seed_vault(sb, [forged])
    (only,) = refusal_section(digest(sb, "-Sample", "0"))
    assert only.startswith(f"- `{forged['id']}` decision, seat a None: no record"), only
    assert only.endswith(NOT_SHOWN), only


def test_refusal_affected_work_says_a_none_may_be_an_unread_log(sb: Sandbox) -> None:
    seed_vault(sb, [rec(item="1", tags=[TAG], **C)])
    sb.set_state(fail=True)
    assert refusal_section(digest(sb, code=4)) == [REFUSAL_UNREAD, REFUSAL_NONE]


def test_refusal_affected_work_flags_a_spooled_record_and_an_unread_list(sb: Sandbox) -> None:
    """A tagged record still in the spool is listed, and flagged, while the vault read fails: the
    list then carries the unread-log line above it, not only an empty list."""
    args = ("-Log", "-Item", "6", "-Class", "C", "-Seat", "manager", "-Recommendation", "ask")
    logged = sb.run(DECISION, *args, "-NoPost", "-Tag", TAG)
    assert logged.returncode == 0, logged.stderr
    did = next(ln for ln in logged.stdout.splitlines() if ln.startswith("LOGGED ")).split()[1]
    sb.set_state(fail=True)
    record = {"id": did, "seat": "manager", "item": "6"}
    assert refusal_section(
        digest(sb, "-Day", id_day(did), "-Sample", "0", code=4), id_day(did)
    ) == [
        REFUSAL_UNREAD,
        line(record, flag=" (spooled, not yet posted)"),
    ]


@pytest.mark.timeout(GUARDED_TIMEOUT_S)
def test_end_to_end_a_record_logged_with_the_tag_is_in_the_digest(sb: Sandbox) -> None:
    day = utc_day_with_room()
    args = ("-Log", "-Item", "9", "-Class", "C", "-Seat", "manager", "-Recommendation", "ask")
    tagged = sb.run(DECISION, *args, "-Undo", "close the PR", "-Tag", TAG)
    assert tagged.returncode == 0, tagged.stderr
    plain = sb.run(DECISION, *args)
    assert plain.returncode == 0, plain.stderr
    did = next(ln for ln in tagged.stdout.splitlines() if ln.startswith("LOGGED ")).split()[1]
    lines = refusal_section(digest(sb, "-Day", day, "-Sample", "0"), day)
    assert lines == listed({"id": did, "seat": "manager", "item": "9"})
