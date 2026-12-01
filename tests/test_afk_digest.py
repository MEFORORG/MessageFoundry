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

REFUSAL = "## Refusal-affected work"
REFUSAL_NONE = "None: no record read in the window carries the tag `refusal-affected-work`."
REFUSAL_UNREAD = "The log was not fully read (INCOMPLETE above), so a tagged record may be missing from this list."
HIDDEN = (
    "its outcome and undo are hidden, because it may still be blind, is linked to a decision "
    "that may be, or has a link that could not be checked"
)
# A hidden record that is not a decision names nothing of itself, and no line says when a hidden
# record will show (Lander holds on PR 3508).
HIDDEN_OTHER = (
    "- a tagged record, hidden because it is linked to a decision that may still be blind, "
    "or a link could not be checked"
)
NOT_C = "[Class B, not C as the ruling requires]"
NOTE_ONLY = (
    "[Class B; tag appears in the note only; check whether this is a tagged record, because "
    "tagged decisions must be Class C]"
)
TAG = "refusal-affected-work"
C: dict[str, Any] = {"class": "C"}


def refusal_section(out: str) -> list[str]:
    """Every line of the section after its heading and intro, up to the next heading."""
    assert out.count(REFUSAL) == 1, out
    body = out.split(REFUSAL, 1)[1].split("\n## ", 1)[0]
    lines = [ln for ln in body.splitlines() if ln.strip()]
    assert lines[0].startswith("Every record tagged"), lines
    return lines[1:]


def test_refusal_affected_work_lists_each_tagged_record_and_no_other(sb: Sandbox) -> None:
    """The positive control is the tagged records themselves: a filter that matched nothing would
    leave the section at its none line, and the equality below would fail on it."""
    tagged = rec(item="4100", seat="builder", undo="withdraw it", tags=[TAG], **C)
    # The window's first day is in; the day before it is not.
    first = rec(day=days_before(59), item="4101", tags=["other", TAG], **C)
    outside = rec(day=days_before(60), item="4104", tags=[TAG], **C)
    # The section shows a later outcome record's outcome, as the decision list does.
    later = rec("outcome", ref=tagged["id"], outcome="answered", seat="lander", **C)
    untagged = rec(item="4102", undo="untagged undo", tags=["other"], **C)
    old_schema = rec(item="4103", undo="old-schema undo", **C)  # no `tags` field at all
    seed_vault(sb, [tagged, first, outside, later, untagged, old_schema])
    lines = refusal_section(digest(sb, "-Sample", "0"))
    assert lines == [
        f"- `{first['id']}` decision, seat manager, item 4101: outcome pending; undo: none named",
        f"- `{tagged['id']}` decision, seat builder, item 4100: outcome answered; "
        "undo: withdraw it",
    ], lines


def test_refusal_affected_work_reads_hand_posted_and_interim_forms(sb: Sandbox) -> None:
    """Another case, a bare string, and the tag as a bare word in the note (the interim form
    decision.ps1's header names) are all listed; the tag joined to other characters is not."""
    upper = rec(item="1", tags=["Refusal-Affected-Work"], **C)
    bare = rec(item="2", tags=TAG, **C)
    noted = rec(item="3", note=f"{TAG}: the push was refused", **C)
    # Punctuation around the word still counts, as korus writes it in backticks.
    wrapped = [
        rec(item=str(n), note=note, **C)
        for n, note in enumerate((f"logged as {TAG}.", f"({TAG})", f"`{TAG}`", f"tag={TAG}"), 4)
    ]
    joined = [
        rec(item=str(n), note=note, **C)
        for n, note in enumerate((f"not-{TAG}-x", f"{TAG}_followup", f"x_{TAG}"), 8)
    ]
    seed_vault(sb, [upper, bare, noted, *wrapped, *joined])
    lines = refusal_section(digest(sb, "-Sample", "0"))
    listed = [ln.split("`")[1] for ln in lines]
    assert listed == [r["id"] for r in (upper, bare, noted, *wrapped)], lines


def test_refusal_affected_work_flags_a_tagged_decision_that_is_not_class_c(sb: Sandbox) -> None:
    """A hand-posted record with the tag in its tags does not pass decision.ps1's Class C check, so
    the digest names the breach. One with the tag only in its note may merely mention it, so it
    gets a question instead, and is still listed. Both are rated, so outcome and undo show."""
    tagged = rec(item="8", tags=[TAG], undo="t")
    noted = rec(item="9", note=TAG, undo="u")
    rated = [
        rec("rating", item=r["item"], ref=r["id"], rating="agree", seat="owner")
        for r in (tagged, noted)
    ]
    seed_vault(sb, [tagged, noted, *rated])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        f"- `{tagged['id']}` decision, seat manager, item 8 {NOT_C}: outcome pending; undo: t",
        f"- `{noted['id']}` decision, seat manager, item 9 {NOTE_ONLY}: outcome pending; undo: u",
    ]


def test_refusal_affected_work_splits_a_hand_posted_tags_string(sb: Sandbox) -> None:
    """A hand-posted `tags` string holding several tags, split at commas and whitespace, newlines
    included, still matches whole tags; a longer tag that contains this one does not."""
    pair = rec(item="1", tags=f"other, {TAG}", **C)
    lines_ = rec(item="2", tags=f"other\n{TAG}", **C)
    longer = rec(item="3", tags=f"other {TAG}-extra", **C)
    seed_vault(sb, [pair, lines_, longer])
    lines = refusal_section(digest(sb, "-Sample", "0"))
    assert [ln.split("`")[1] for ln in lines] == [pair["id"], lines_["id"]], lines


def test_refusal_affected_work_prints_none_when_nothing_is_tagged(sb: Sandbox) -> None:
    seed_vault(sb, [rec(item="1", tags=["other"]), rec(item="2")])
    assert refusal_section(digest(sb, "-Sample", "0")) == [REFUSAL_NONE]


def test_refusal_affected_work_shows_with_the_kill_switch_on(sb: Sandbox) -> None:
    sb.set_state(variables={"MEFOR_AFK_KILL": "on"})
    tagged = rec(item="7", undo="revert it", tags=[TAG], **C)
    seed_vault(sb, [tagged])
    out = digest(sb, "-Sample", "0")
    assert "Kill switch: **ON**" in out
    assert refusal_section(out) == [
        f"- `{tagged['id']}` decision, seat manager, item 7: outcome pending; undo: revert it"
    ]


@pytest.mark.parametrize("sample", ["0", "1"])
def test_refusal_affected_work_hides_an_unrated_class_b_decisions_give_aways(
    sb: Sandbox, sample: str
) -> None:
    """Drawn or not, an unrated Class B decision may still be drawn blind by a later run, so its
    outcome and undo stay hidden, and so does a tagged record about it."""
    tagged = rec(item="8", recommendation="go", undo="secret undo", tags=[TAG])
    reversal = rec("outcome", item="8", ref=tagged["id"], outcome="reversed", tags=[TAG])
    seed_vault(sb, [tagged, reversal])
    out = digest(sb, "-Sample", sample)
    assert refusal_section(out) == [
        f"- `{tagged['id']}` decision, seat manager, item 8 {NOT_C}: {HIDDEN}",
        HIDDEN_OTHER,
    ]
    # The day's decision list shows an undrawn decision's outcome, as it did before this section,
    # so with no draw only the section is checked; with one, the whole digest is.
    shown = out if sample == "1" else "\n".join(refusal_section(out))
    assert "secret undo" not in shown and "outcome reversed" not in shown


def test_refusal_affected_work_shows_a_rated_class_b_decisions_outcome_and_undo(
    sb: Sandbox,
) -> None:
    """The negative control for the hiding above: once the owner has rated it, a Class B
    decision is no longer blind, so its outcome and undo show."""
    tagged = rec(item="8", recommendation="go", undo="shown undo", tags=[TAG])
    rating = rec("rating", item="8", ref=tagged["id"], rating="agree", seat="owner")
    seed_vault(sb, [tagged, rating])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        f"- `{tagged['id']}` decision, seat manager, item 8 {NOT_C}: outcome pending; "
        "undo: shown undo"
    ]


def test_refusal_affected_work_hides_a_record_about_a_decision_it_did_not_read(
    sb: Sandbox,
) -> None:
    """The review probe's shape: the decision a tagged record refers to was not read (its day's
    read failed, it sits in another machine's spool, or it is older than the window), so it may
    be blind, and the record's outcome stays hidden."""
    unread = f"d{days_before(3).replace('-', '')}T120000000-abcdef"
    about = rec("outcome", item="8", ref=unread, outcome="answered-secret", tags=[TAG], **C)
    seed_vault(sb, [about])
    out = digest(sb, "-Sample", "0")
    assert refusal_section(out) == [HIDDEN_OTHER]
    assert "answered-secret" not in out


def test_refusal_affected_work_names_nothing_of_a_hidden_reversal(sb: Sandbox) -> None:
    """A tagged reversal of an unrated Class B decision shows no id, kind, seat or item: read
    beside the reversals section's line, any of them could say which blind decision was
    reversed."""
    blind = rec(item="8", recommendation="go", undo="u")
    reversal = rec(
        "outcome", item="81", ref=blind["id"], outcome="reversed", seat="lander", tags=[TAG]
    )
    seed_vault(sb, [blind, reversal])
    # Drawn, so the reversals section hides it too, and the whole digest is checked.
    out = digest(sb, "-Sample", "1")
    assert f"### `{blind['id']}`" in out, "the blind decision was not drawn"
    lines = refusal_section(out)
    assert lines == [HIDDEN_OTHER]
    for leak in (reversal["id"], blind["id"], "81", "lander", "outcome"):
        assert leak not in "\n".join(lines), leak
    assert reversal["id"] not in out and "item 81" not in out


def test_refusal_affected_work_follows_builds_on_and_ref_chains_to_a_blind_decision(
    sb: Sandbox,
) -> None:
    """A Class C decision whose undo could show a blind choice is hidden when it reaches an
    unrated Class B decision through buildsOn directly, or through a chain of ref and buildsOn."""
    blind = rec(item="8", recommendation="go")
    direct = rec(item="1", undo="secret one", buildsOn=[blind["id"]], tags=[TAG], **C)
    middle = rec("outcome", item="2", ref=blind["id"], outcome="noted", **C)
    chained = rec(item="3", undo="secret two", ref=middle["id"], tags=[TAG], **C)
    # ref, then buildsOn past the first hop.
    step = rec(item="4", buildsOn=[blind["id"]], **C)
    mixed = rec(item="5", undo="secret three", ref=step["id"], tags=[TAG], **C)
    # The outcome this section prints comes from a later outcome record, which builds on it.
    told = rec(item="6", undo="secret four", tags=[TAG], **C)
    told_out = rec("outcome", item="6", ref=told["id"], buildsOn=[blind["id"]], outcome="go")
    seed_vault(sb, [blind, direct, middle, chained, step, mixed, told, told_out])
    lines = refusal_section(digest(sb, "-Sample", "0"))
    assert lines == [
        f"- `{r['id']}` decision, seat manager, item {r['item']}: {HIDDEN}"
        for r in (direct, chained, mixed, told)
    ], lines
    assert "secret" not in "\n".join(lines)


def test_refusal_affected_work_ends_on_a_link_loop(sb: Sandbox) -> None:
    """Two read Class C decisions that build on each other are a loop with nothing blind in it:
    the walk ends, and both show."""
    first = rec(item="1", undo="u1", tags=[TAG], **C)
    second = rec(item="2", undo="u2", buildsOn=[first["id"]], tags=[TAG], **C)
    first["buildsOn"] = [second["id"]]
    seed_vault(sb, [first, second])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        f"- `{first['id']}` decision, seat manager, item 1: outcome pending; undo: u1",
        f"- `{second['id']}` decision, seat manager, item 2: outcome pending; undo: u2",
    ]


def test_refusal_affected_work_shows_a_decision_about_a_record_it_read(sb: Sandbox) -> None:
    """The negative control: a Class C decision whose ref is a tripwire the digest read is about
    nothing blind, so its outcome and undo show."""
    trip = rec("tripwire", note="Bash command carried: git push", **C)
    decided = rec(item="8", ref=trip["id"], undo="revert", tags=[TAG], **C)
    seed_vault(sb, [trip, decided])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        f"- `{decided['id']}` decision, seat manager, item 8: outcome pending; undo: revert"
    ]


def test_refusal_affected_work_shows_a_hand_posted_other_kind_as_itself(sb: Sandbox) -> None:
    decided = rec(item="5", undo="u", **C)
    other = rec("outcome", item="5", ref=decided["id"], outcome="done", tags=[TAG])
    seed_vault(sb, [decided, other])
    assert refusal_section(digest(sb, "-Sample", "0")) == [
        f"- `{other['id']}` outcome, seat manager, item 5: not a decision on `{decided['id']}`, "
        "outcome done"
    ]


def test_refusal_affected_work_keeps_one_line_per_record(sb: Sandbox) -> None:
    forged = rec("outcome", item="5", outcome=f"done\n{REFUSAL_NONE}", tags=[TAG], seat="a\nb")
    seed_vault(sb, [forged])
    (line,) = refusal_section(digest(sb, "-Sample", "0"))
    assert line.startswith(f"- `{forged['id']}` outcome, seat a b, item 5: not a decision"), line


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
    assert refusal_section(digest(sb, "-Day", id_day(did), "-Sample", "0", code=4)) == [
        REFUSAL_UNREAD,
        f"- `{did}` decision, seat manager, item 6: outcome pending; undo: none named"
        " (spooled, not yet posted)",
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
    lines = refusal_section(digest(sb, "-Day", day, "-Sample", "0"))
    assert lines == [
        f"- `{did}` decision, seat manager, item 9: outcome pending; undo: close the PR"
    ]
