# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Two blocks moved from CLAUDE.md section 5 to docs/roles/GOVERNANCE.md intact; the merge bullet stayed.

On 2026-11-30 (record d20261130T205934217-adcecf) the Lander's conflict-resolution and auto-merge
paragraphs, and the held-PR repair and transfer paragraphs, moved verbatim out of root
``CLAUDE.md`` section 5. Each place they left keeps an index stub. The merge bullet under *Branch,
commit one layer, open the PR* stayed in ``CLAUDE.md``, because it holds rules that bind every seat
and every session must keep loading. The ways this rots silently, each pinned here, every check
with a control that runs it on a changed copy in memory and shows it fails:

  1. A stub and the moved text drift apart: a lead is renamed, dropped, truncated or listed at the
     wrong place, and a reader following a citation lands on nothing.
  2. The moved text, or the merge bullet that stayed, is edited while claiming to be verbatim. Both
     are pinned to SHA-256s of the text at engine ``origin/main`` ``78963cedfe1``.
  3. The move stops telling a seat to read the moved rules: a stub instruction, a reading duty, a
     finding aid, the header text, a card pointer or the Lander card's five safeguards go missing.
  4. Banned phrases appear in the header or a stub: text saying the standing delegation governs who
     decides, or the refusal section an earlier revision carried.
  5. The always-loaded text stops warning that a write-access push leaves auto-merge armed, or
     loses the ``--disable-auto`` step, or the cards, METHOD.md or AUTONOMY-PLAN.md stop naming
     ``docs/roles/GOVERNANCE.md`` where the Lander's hold of 2026-12-02 asked.
  6. The manager card gains an arrival step beyond its one line scoped to the Repair Manager.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
CLAUDE_MD = _REPO / "CLAUDE.md"
GOVERNANCE = _REPO / "docs" / "roles" / "GOVERNANCE.md"
METHOD = _REPO / "docs" / "METHOD.md"
CARDS = _REPO / "docs" / "roles"
CI = _REPO / ".github" / "workflows" / "ci.yml"
_GOV = "docs/roles/GOVERNANCE.md"
_THIS = "tests/test_claude_md_governance_move.py"

#: SHA-256 of the two moved blocks, concatenated in order, LF line endings, computed from
#: ``git show 78963cedfe1:CLAUDE.md``. 11908 bytes.
MOVED_SHA256 = "02d5811a82f3d01bc74f60236cfb39413a0795325362dbb1df2868e3987f3be9"
#: SHA-256 of the merge bullet, from its "- **The merge is the Lander's" line to the line before
#: "- **A PR's merge state", LF line endings, at ``78963cedfe1``. 9704 bytes.
MERGE_BULLET_SHA256 = "57cd6d8323f584457de2aa9faa86ec9e3f68a13179f91cd54b2c541eebcad9b0"
MOVED_BLOCKS = 2

#: Every lead each moved block's stub must list, exactly: each bold span, wherever it sits, and the
#: opening clause of the one paragraph that does not open in bold. The SHA pin freezes the blocks,
#: and ``unlisted_bold_leads`` catches a bold lead this literal misses.
REQUIRED_LEADS: tuple[tuple[str, ...], ...] = (
    (
        "**THE LANDER MAY RESOLVE A CONFLICT THAT TOUCHES CODE. OWNER RULING 2026-09-29, IN SESSION.**",
        "**The Lander may arm auto-merge in two cases (owner ruling 2026-10-07).**",
        "**Safeguards for both cases (Manager decision 2026-10-07; the owner was told).**",
        "**A required context with no check run on the head yet is pending**",
        "Where *4c* tells an author to push again",
    ),
    (
        "**The Lander may send a repair Builder subagent to a held PR as soon as the hold is posted**",
        "**Repairing at once, and the shorter windows in the next paragraph, raise at least this risk:**",
        "**A held PR whose author has not acknowledged the hold within 30 minutes transfers to the "
        "Repair Manager.**",
    ),
)

# ---- text the Lander's holds require, quoted from them

BIND = "bind exactly as if they still stood here"
#: The acts and reading duties in the stub instruction, each one checked on its own.
STUB_ACTS = (
    "arm auto-merge",
    "enqueue or merge a PR",
    "resolve a conflict as the Lander",
    "act on or answer a hold",
    "tell an author to push again",
    "send or work as a repair Builder",
    "or transfer, take over or cancel the transfer of a held PR",
)
STUB_DUTIES = (
    "Read all of `docs/roles/GOVERNANCE.md` before you",
    "The Lander reads it at the start of each session",
    "the Watchdog and every Repair Manager read it on arrival",
    "Anyone who has read it, or does one of these acts, reads it again after any compaction",
    "This applies to every seat and every PR author, including Builders, Special and sessions with "
    "no role card",
)
STUB_INSTRUCTION = (
    "**These leads are only an index. They leave out conditions and give no permission.** Read all of "
    "`docs/roles/GOVERNANCE.md` before you arm auto-merge, enqueue or merge a PR, resolve a conflict as "
    "the Lander, act on or answer a hold, tell an author to push again, send or work as a repair "
    "Builder, or transfer, take over or cancel the transfer of a held PR. Role cards call these the "
    "stub-listed acts. The Lander reads it at the start of each session, and the Watchdog and every "
    "Repair Manager read it on arrival. Anyone who has read it, or does one of these acts, reads it "
    "again after any compaction. This applies to every seat and every PR author, including Builders, "
    "Special and sessions with no role card."
)
FIRST_STUB_AFTER = (
    "The two auto-merge cases, the safeguards and the full 2026-09-29 conflict ruling that this "
    "section cites are in that file."
)
REPAIR_BEFORE = (
    "The owner's instruction of 2026-11-26, which the merge bullet says is quoted in the "
    "repair-Builder paragraph above, is quoted in that file. The paragraph below does not quote it."
)
REPAIR_AND_AUTHOR = (
    "**A repair Builder** fetches before it pushes, never force-pushes, stops if the head moved, "
    "stops at any refusal, and makes only the fixes the hold names. **The author of a held PR** must "
    "read the full `hold-ack`, 30-minute transfer and `author-session-closed` rules there before "
    "replying."
)
HEADER_TEXT = (
    "# Conflict, auto-merge and held-PR repair governance, moved from CLAUDE.md section 5",
    "under the Owner's delegation of 2026-11-29 (the `empower` skill, *The standing delegation*). The "
    "Owner did not answer this question, and this note is not authority for any other change. Record "
    "d20261201T031319508-c10934 narrowed the move.",
    "**These paragraphs bind exactly as `CLAUDE.md` section 5 does.**",
    "The Lander reads this file at the start of each session. The Watchdog and every Repair Manager "
    "read it on arrival. Anyone else reads it before an act listed in `CLAUDE.md` section 5's stubs. "
    "Anyone who has read it, or does one of those acts, reads it again after any compaction.",
    "The reading instructions here, in the stubs and in the role cards are new, because this text no "
    "longer loads with `CLAUDE.md`. They do not change a moved rule or who decides anything.",
    "Location note, 2026-11-30: a reference to a neighbouring moved paragraph means that paragraph in "
    "this file. The references below name text that stayed in `CLAUDE.md` section 5. At least these: in",
)
METHOD_TEXT = (
    "its 2026-10-07 exception in `docs/roles/GOVERNANCE.md`.",
    "which moved from `CLAUDE.md` section 5 to `docs/roles/GOVERNANCE.md` on 2026-11-30.",
    "every rule it sat beside stayed in `CLAUDE.md` at that time. Some of those rules moved to "
    "`docs/roles/GOVERNANCE.md` on 2026-11-30.",
    "Where a block disagrees with the current rules in `CLAUDE.md` or `docs/roles/GOVERNANCE.md`, "
    "the current rules win.",
)
#: The push warning and disarm step every session must still load, so they stay in CLAUDE.md,
#: outside both stubs, as well as in the moved text.
ALWAYS_LOADED = (
    "**A write-access push leaves auto-merge armed**",
    "so a head pushed after arming can merge with no review",
    "disarm first with `gh pr merge <N> --disable-auto` and read the state back",
    "that command does not remove the entry (korus `docs/TIPS-AND-TRICKS.md`), so tell the author "
    "to wait",
)
#: METHOD.md's four "current rules win" lines, each naming GOVERNANCE.md, and the form they replaced.
METHOD_RULES_WIN = (
    "disagrees with the current rules in `CLAUDE.md` or `docs/roles/GOVERNANCE.md`, the current "
    "rules win."
)
METHOD_RULES_WIN_COUNT = 4
METHOD_STALE = "`CLAUDE.md` now disagree, `CLAUDE.md` wins"
AUTONOMY = _REPO / "docs" / "AUTONOMY-PLAN.md"
AUTONOMY_LIVE = (
    "**What is live:** the Class C row's listing of `docs/roles/GOVERNANCE.md`, from engine PR 3505 "
    "above, applies."
)
CARD_POINTER = "Before a stub-listed act, read `docs/roles/GOVERNANCE.md`."
ARRIVAL_STEP = {
    "lander": "2. Read `docs/roles/GOVERNANCE.md` at the start of each session; it holds the conflict, "
    "auto-merge and held-PR repair rules moved out of CLAUDE.md section 5.",
    "watchdog": "2. Read `docs/roles/GOVERNANCE.md` on arrival; it holds the conflict, auto-merge and "
    "held-PR repair rules moved out of CLAUDE.md section 5.",
}
#: The manager card's one arrival line, scoped to the Repair Manager, in its On arrival section.
#: Apart from it and CARD_POINTER, the manager card may not name the file at all, in any case, so
#: no generic Manager arrival step can be worded past the check.
REPAIR_MANAGER_ARRIVAL = "4. Repair Manager: read `docs/roles/GOVERNANCE.md` on arrival."
_ON_ARRIVAL = "## On arrival"
LANDER_REREAD = (
    "Read `docs/roles/GOVERNANCE.md` again after a compaction and before any stub-listed act."
)
LANDER_SAFEGUARDS = (
    "every required context with a completed green result on the re-read head",
    "`--match-head-commit` on it",
    "its SHA posted on the PR",
    "a `merged`/`mergeQueueEntry`/`autoMergeRequest` readback",
    "a `headRefOid` check after the merge",
)
#: Phrases banned from the header and the stubs.
BANNED = ("governs who decides", "standing delegation governs", "Refusal-affected work")

_MARKER = "moved verbatim to [`docs/roles/GOVERNANCE.md`](docs/roles/GOVERNANCE.md)"
#: Each stub runs from its marker line to the paragraph that follows it in CLAUDE.md.
_STUB_ENDS = ("**ASVS record work is a Manager's", "**Every seat but Special runs")
_BLOCK = re.compile(
    r"<!-- moved-verbatim:begin (\d+) -->\n(.*?)<!-- moved-verbatim:end \1 -->", re.DOTALL
)
_LIST_ITEM = re.compile(r"^(\s*)- (.+)$")
# A bold span, which may hold a single-asterisk italic such as *"Sign R1-R9"*.
_BOLD = re.compile(r"\*\*(?:(?!\*\*).)+\*\*")
# How far past the marker a stub's wrapped prose may run before its list must start.
_STUB_SPAN = 16
# A moved sentence shorter than this may be ordinary prose CLAUDE.md legitimately repeats.
_MIN_LINE = 60
_MERGE_START = "- **The merge is the Lander's, and NO LABEL BLOCKS IT.**"
_MERGE_END = "- **A PR's merge state is a join over clocks.**"


def _read(path: Path) -> str:
    # Text mode folds a Windows checkout's CRLF to LF, so the pins are checkout-independent.
    return path.read_text(encoding="utf-8")


def _fold(text: str) -> str:
    """Whitespace folded to single spaces, so wrapping and indent never decide a match."""
    return " ".join(text.split())


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stubs(claude: str) -> list[list[str]]:
    """The leads each stub in CLAUDE.md lists, one list per stub in file order."""
    lines = claude.splitlines()
    found: list[list[str]] = []
    for i, line in enumerate(lines):
        if _MARKER not in line:
            continue
        entries: list[str] = []
        j = i + 1
        while j < min(len(lines), i + _STUB_SPAN) and not _LIST_ITEM.match(lines[j]):
            j += 1
        first = _LIST_ITEM.match(lines[j]) if j < len(lines) else None
        assert first, f"stub at line {i + 1} lists no leads within {_STUB_SPAN} lines"
        # Only the stub's own list: a sibling bullet at another indent ends it.
        indent = first.group(1)
        while j < len(lines) and (m := _LIST_ITEM.match(lines[j])) and m.group(1) == indent:
            entries.append(m.group(2).strip())
            j += 1
        found.append(entries)
    return found


def stub_entries(claude: str) -> list[str]:
    return [entry for stub in stubs(claude) for entry in stub]


def stub_texts(claude: str) -> list[str]:
    """Each stub's whole folded text, from its marker line up to the paragraph that ends it."""
    out = []
    start = 0
    for end_lead in _STUB_ENDS:
        marker = claude.find(_MARKER, start)
        para = claude.rfind("\n\n", 0, marker) + 2 if marker >= 0 else -1
        end = claude.find(end_lead, marker) if marker >= 0 else -1
        out.append(_fold(claude[para:end]) if 0 <= para < end else "")
        start = max(end, start)
    return out


def governance_header(governance: str) -> str:
    return _fold(governance.split("<!-- moved-verbatim:begin 1 -->", 1)[0])


def moved_blocks(governance: str) -> list[str]:
    return [m.group(2) for m in _BLOCK.finditer(governance)]


def merge_bullet(claude: str) -> str:
    """The merge bullet as CLAUDE.md holds it, or "" when it is not there whole."""
    start = claude.find(_MERGE_START)
    end = claude.find(_MERGE_END)
    return claude[start:end] if 0 <= start < end else ""


# ---- checks: each returns its problems, so a control can run it on a changed copy


def pin_problems(claude: str, governance: str) -> list[str]:
    problems = []
    blocks = moved_blocks(governance)
    if len(blocks) != MOVED_BLOCKS:
        problems.append(f"{_GOV} holds {len(blocks)} moved blocks, not {MOVED_BLOCKS}")
    if claude.count(_MARKER) != MOVED_BLOCKS:
        problems.append(f"CLAUDE.md has {claude.count(_MARKER)} stub markers, not {MOVED_BLOCKS}")
    if _sha("".join(blocks)) != MOVED_SHA256:
        problems.append(
            f"the moved text in {_GOV} changed. It moved verbatim, so an edit must change "
            "MOVED_SHA256 and REQUIRED_LEADS in the same commit, deliberately, and must also correct "
            f"{_GOV}'s header, which says the text moved byte for byte"
        )
    bullet = merge_bullet(claude)
    if _sha(bullet) != MERGE_BULLET_SHA256:
        problems.append(
            "the merge bullet in CLAUDE.md changed. Check that change first: it binds every seat and "
            "stayed in CLAUDE.md on purpose. Only then update MERGE_BULLET_SHA256"
        )
    if bullet and _fold(bullet)[:200] in _fold(governance):
        problems.append(f"the merge bullet is repeated in {_GOV}")
    return problems


def mismatches(claude: str, governance: str) -> list[str]:
    """Every way the stubs and the moved text fail to index each other. Empty means they agree.

    Stub N indexes block N, so an entry listed at the wrong place is reported too.
    """
    problems = []
    listed = stubs(claude)
    blocks = moved_blocks(governance)
    if len(listed) != len(blocks):
        problems.append(f"CLAUDE.md has {len(listed)} stubs for {len(blocks)} moved blocks")
    for n, (entries, block, required) in enumerate(
        zip(listed, blocks, REQUIRED_LEADS, strict=False), 1
    ):
        folded = _fold(block)
        for lead in required:
            if folded.count(lead) != 1:
                problems.append(
                    f"lead found {folded.count(lead)} times in block {n}, not once: {lead}"
                )
            if entries.count(lead) != 1:
                problems.append(f"moved lead has no single CLAUDE.md stub entry: {lead[:80]}")
        for entry in entries:
            if entry not in required:
                problems.append(
                    f"stub {n} entry is not an exact lead of block {n} in {_GOV}: {entry}"
                )
    return problems


def unlisted_bold_leads(governance: str) -> list[str]:
    """Bold spans in a moved block that REQUIRED_LEADS does not name, so no stub must index them."""
    return [
        span
        for block, required in zip(moved_blocks(governance), REQUIRED_LEADS, strict=False)
        for span in _BOLD.findall(_fold(block))
        if span not in required
    ]


def moved_lines_still_in(claude: str, blocks: list[str]) -> list[str]:
    """Moved sentences of at least ``_MIN_LINE`` characters that CLAUDE.md still carries.

    Both sides are whitespace-folded, so a re-paste is caught however it is wrapped. A sentence
    that is part of a stub entry is the index itself, not a re-paste.
    """
    in_claude = _fold(claude)
    entries = stub_entries(claude)
    found = []
    for block in blocks:
        for sentence in _fold(block).split(". "):
            if len(sentence) < _MIN_LINE or any(sentence in e for e in entries):
                continue
            if sentence in in_claude:
                found.append(sentence)
    return found


def telling_problems(claude: str, governance: str, method: str) -> list[str]:
    """Every required telling that is absent from the stubs, the header or METHOD.md."""
    return (
        stub_telling_problems(stub_texts(claude))
        + header_telling_problems(governance)
        + method_telling_problems(method)
    )


def stub_telling_problems(texts: list[str]) -> list[str]:
    """What each folded stub text must say: the bind line, the instruction, every act and duty."""
    problems = []
    for n, text in enumerate(texts, 1):
        if not text:
            problems.append(f"stub {n} not found")
            continue
        if BIND not in text:
            problems.append(f"stub {n} lacks '{BIND}'")
        if _fold(STUB_INSTRUCTION) not in text:
            problems.append(f"stub {n} lacks the read-the-rules instruction")
        problems += [f"stub {n} lacks act: {a}" for a in STUB_ACTS if a not in text]
        problems += [f"stub {n} lacks duty: {d}" for d in STUB_DUTIES if d not in text]
    if len(texts) == MOVED_BLOCKS:
        after_first = _fold(f"- {REQUIRED_LEADS[0][-1]} {FIRST_STUB_AFTER}")
        if after_first not in texts[0]:
            problems.append("the first stub lacks the finding aid after its list")
        after_repair = _fold(f"- {REQUIRED_LEADS[1][-1]} {REPAIR_BEFORE} {REPAIR_AND_AUTHOR}")
        if after_repair not in texts[1]:
            problems.append(
                "the repair stub lacks the 2026-11-26 aid or the repair and author text"
            )
    else:
        problems.append(f"found {len(texts)} stubs, not {MOVED_BLOCKS}")
    return problems


def always_loaded_problems(claude: str) -> list[str]:
    """The push warning and disarm step, each once in CLAUDE.md and in neither stub."""
    folded = _fold(claude)
    texts = stub_texts(claude)
    return [
        f"CLAUDE.md lacks, outside the stubs: {a[:60]}"
        for a in ALWAYS_LOADED
        if folded.count(a) != 1 or any(a in t for t in texts)
    ]


def header_telling_problems(governance: str) -> list[str]:
    header = governance_header(governance)
    return [f"{_GOV} header lacks: {h[:60]}" for h in HEADER_TEXT if _fold(h) not in header]


def method_telling_problems(method: str) -> list[str]:
    folded = _fold(method)
    problems = [f"METHOD.md lacks: {m[:60]}" for m in METHOD_TEXT if _fold(m) not in folded]
    if folded.count(METHOD_RULES_WIN) != METHOD_RULES_WIN_COUNT:
        problems.append(
            f"METHOD.md has {folded.count(METHOD_RULES_WIN)} lines naming GOVERNANCE.md as current "
            f"rules, not {METHOD_RULES_WIN_COUNT}"
        )
    if METHOD_STALE in folded:
        problems.append("METHOD.md still says only CLAUDE.md wins")
    return problems


def autonomy_problems(plan: str) -> list[str]:
    if _fold(AUTONOMY_LIVE) in _fold(plan):
        return []
    return ["AUTONOMY-PLAN.md 'What is live' does not say the GOVERNANCE.md listing applies"]


def card_problems(cards: dict[str, str]) -> list[str]:
    problems = []
    folded = {name: _fold(text) for name, text in cards.items()}
    for name in ("builder", "manager", "special"):
        if CARD_POINTER not in folded[name]:
            problems.append(f"{name} card lacks the pointer")
    for name, step in ARRIVAL_STEP.items():
        if _fold(step) not in folded[name]:
            problems.append(f"{name} card lacks the arrival step")
    manager = folded["manager"]
    arrival = manager.split(_ON_ARRIVAL, 1)[1].split(" ## ", 1)[0] if _ON_ARRIVAL in manager else ""
    if manager.count(REPAIR_MANAGER_ARRIVAL) != 1 or REPAIR_MANAGER_ARRIVAL not in arrival:
        problems.append("manager card lacks the one Repair Manager arrival line")
    rest = manager.replace(REPAIR_MANAGER_ARRIVAL, "", 1).replace(CARD_POINTER, "", 1)
    if "governance.md" in rest.lower():
        problems.append("manager card has an arrival step")
    if LANDER_REREAD not in folded["lander"]:
        problems.append("lander card lacks the reread line")
    problems += [
        f"lander card lacks safeguard: {s}" for s in LANDER_SAFEGUARDS if s not in folded["lander"]
    ]
    return problems


def banned_in(claude: str, governance: str) -> list[str]:
    places = {"header": governance_header(governance)}
    places.update({f"stub {n}": t for n, t in enumerate(stub_texts(claude), 1)})
    return [f"{where}: {p}" for where, text in places.items() for p in BANNED if p in text]


def doc_guards(ci: str) -> list[str]:
    m = re.search(r'DOC_GUARDS="([^"]+)"', ci)
    return m.group(1).split() if m else []


def _cards() -> dict[str, str]:
    names = ("builder", "lander", "manager", "special", "watchdog")
    return {n: _read(CARDS / f"{n}.card.md") for n in names}


# ---- pins


def test_the_pins_hold() -> None:
    assert len(REQUIRED_LEADS) == MOVED_BLOCKS
    assert pin_problems(_read(CLAUDE_MD), _read(GOVERNANCE)) == []


def test_each_pin_fails_on_a_changed_copy() -> None:
    claude, gov = _read(CLAUDE_MD), _read(GOVERNANCE)
    changed_block = gov.replace("governs the route.", "governs the route, mostly.", 1)
    # A sentence in the bullet's body, well away from its first and last lines.
    body = "the holds below are the Lander's own."
    assert claude.count(body) == 1
    changed_bullet = claude.replace(body, "the holds below are the Lander's, mostly.", 1)
    one_block = re.sub(
        r"<!-- moved-verbatim:begin 2 -->.*?<!-- moved-verbatim:end 2 -->", "", gov, flags=re.S
    )
    extra_marker = claude + "\n" + _MARKER + "\n"
    with_bullet = gov + "\n" + merge_bullet(claude)
    for label, (c, g), expect in (
        ("moved block edited", (claude, changed_block), "MOVED_SHA256"),
        ("merge bullet body edited", (changed_bullet, gov), "MERGE_BULLET_SHA256"),
        ("a block removed", (claude, one_block), "moved blocks, not"),
        ("an extra marker", (extra_marker, gov), "stub markers, not"),
        ("merge bullet repeated", (claude, with_bullet), "repeated in"),
    ):
        assert c != claude or g != gov, label
        assert any(expect in p for p in pin_problems(c, g)), label


# ---- the index


def test_stubs_and_moved_text_index_each_other() -> None:
    assert mismatches(_read(CLAUDE_MD), _read(GOVERNANCE)) == []
    assert unlisted_bold_leads(_read(GOVERNANCE)) == []


def test_index_controls() -> None:
    claude, gov = _read(CLAUDE_MD), _read(GOVERNANCE)
    end = "<!-- moved-verbatim:end 2 -->"
    added = gov.replace(end, "**A new ruling binds here.**\n" + end)
    assert unlisted_bold_leads(added) == ["**A new ruling binds here.**"]
    arm = REQUIRED_LEADS[0][1]
    assert mismatches(claude, gov.replace(arm, "**Auto-merge.**")), "lead removed from block"
    held = REQUIRED_LEADS[1][2]
    assert mismatches(claude.replace(f"- {held}\n", ""), gov), "stub entry removed"
    truncated = claude.replace(f"- {held}\n", "- **A held PR whose author\n")
    assert any("not an exact lead" in p for p in mismatches(truncated, gov))
    misplaced = claude.replace(f"- {held}\n", "").replace(f"- {arm}\n", f"- {arm}\n- {held}\n")
    assert any("not an exact lead of block 1" in p for p in mismatches(misplaced, gov))


def test_the_moved_text_left_claude_md() -> None:
    assert moved_lines_still_in(_read(CLAUDE_MD), moved_blocks(_read(GOVERNANCE))) == []


def test_a_re_pasted_paragraph_fails_the_left_check() -> None:
    blocks = moved_blocks(_read(GOVERNANCE))
    paragraph = re.split(r"\n\s*\n", blocks[1])[1]
    pasted = _read(CLAUDE_MD) + "\n" + _fold(paragraph) + "\n"
    assert moved_lines_still_in(pasted, blocks), "a rewrapped re-paste went unreported"


# ---- who is told


def test_every_seat_is_still_told() -> None:
    assert telling_problems(_read(CLAUDE_MD), _read(GOVERNANCE), _read(METHOD)) == []
    assert autonomy_problems(_read(AUTONOMY)) == []


def test_each_telling_fails_when_removed() -> None:
    claude, gov, method = _read(CLAUDE_MD), _read(GOVERNANCE), _read(METHOD)
    texts = stub_texts(claude)
    assert stub_telling_problems(texts) == []
    for n in range(MOVED_BLOCKS):
        for phrase in (BIND, *STUB_ACTS, *STUB_DUTIES):
            assert phrase in texts[n], (n, phrase)
            broken = list(texts)
            broken[n] = texts[n].replace(phrase, "")
            assert stub_telling_problems(broken), f"stub {n + 1} without: {phrase}"
    weakened = claude.replace(BIND, "bind as if they still stood here", 1)
    assert any(BIND in p for p in stub_telling_problems(stub_texts(weakened)))
    for n, aid in ((0, FIRST_STUB_AFTER), (1, REPAIR_BEFORE), (1, REPAIR_AND_AUTHOR)):
        broken = list(texts)
        broken[n] = texts[n].replace(_fold(aid), "")
        assert broken[n] != texts[n] and stub_telling_problems(broken), aid[:40]
    assert stub_telling_problems(texts[:1]), "a missing stub"
    for h in HEADER_TEXT:
        header = governance_header(gov)
        assert _fold(h) in header, h
        broken_gov = header.replace(_fold(h), "") + "\n<!-- moved-verbatim:begin 1 -->"
        assert header_telling_problems(broken_gov), h
    for m in METHOD_TEXT:
        assert method_telling_problems(_fold(method).replace(_fold(m), "")), m
    # Reverting any one of the four lines to the CLAUDE.md-only form fails.
    folded = _fold(method)
    assert folded.count(METHOD_RULES_WIN) == METHOD_RULES_WIN_COUNT
    reverted = folded.replace(f"a block {METHOD_RULES_WIN}", f"a block and {METHOD_STALE}.", 1)
    assert reverted != folded and method_telling_problems(reverted)
    plan = _read(AUTONOMY)
    assert plan.count("from engine PR 3505 above, applies.") == 1
    assert autonomy_problems(plan.replace("from engine PR 3505 above, applies.", "is listed.", 1))


def test_the_push_warning_stays_in_always_loaded_text() -> None:
    assert always_loaded_problems(_read(CLAUDE_MD)) == []


def test_the_push_warning_check_fails_when_removed_or_moved_into_a_stub() -> None:
    # Mutations run on the raw file, so stub_texts finds the real stub boundaries.
    claude = _read(CLAUDE_MD)
    start = claude.find(ALWAYS_LOADED[0])
    tail = "before telling an author to push again."
    end = claude.find(tail, start) + len(tail)
    assert 0 <= start < end - len(tail), "the warning's text was not found"
    chunk = claude[start:end]
    assert all(a in _fold(chunk) for a in ALWAYS_LOADED)
    cut = claude[:start] + claude[end:]
    assert always_loaded_problems(cut), "removed"
    asvs = "\n\n**ASVS record work"
    into_stub_1 = cut.replace(asvs, f"\n{chunk}{asvs}", 1)
    every_seat = "\n\n**Every seat but Special runs"
    into_stub_2 = cut.replace(every_seat, f"\n{chunk}{every_seat}", 1)
    for label, text in (("stub 1", into_stub_1), ("stub 2", into_stub_2)):
        assert text != cut, label
        assert always_loaded_problems(text), f"moved into {label}"
    # Placed outside both stubs, as in the roster's neighbourhood, it passes: the boundary is real.
    roster = "\n\n### The KORUS roster"
    assert claude.count(roster) == 1
    outside = cut.replace(roster, f"\n\n{chunk}{roster}", 1)
    assert always_loaded_problems(outside) == []


def test_every_card_carries_its_pointer_and_the_lander_its_safeguards() -> None:
    assert card_problems(_cards()) == []


def test_each_card_check_fails_when_its_text_is_removed() -> None:
    cards = {n: _fold(t) for n, t in _cards().items()}
    removals = [
        ("builder", CARD_POINTER),
        ("manager", CARD_POINTER),
        ("special", CARD_POINTER),
        ("lander", _fold(ARRIVAL_STEP["lander"])),
        ("watchdog", _fold(ARRIVAL_STEP["watchdog"])),
        ("lander", LANDER_REREAD),
        ("manager", REPAIR_MANAGER_ARRIVAL),
        *(("lander", s) for s in LANDER_SAFEGUARDS),
    ]
    for name, text in removals:
        assert text in cards[name], (name, text)
        broken = dict(cards, **{name: cards[name].replace(text, "")})
        assert card_problems(broken), f"{name}: {text[:40]}"
    with_step = dict(
        cards, manager=cards["manager"] + " Read `docs/roles/GOVERNANCE.md` on arrival."
    )
    assert "manager card has an arrival step" in card_problems(with_step)
    # The allowance is the one scoped line, not the words around it: a lower-case generic step, a
    # second copy of the line, and the line with its scope dropped all fail.
    for extra in (
        " read `docs/roles/GOVERNANCE.md` on arrival.",
        " " + REPAIR_MANAGER_ARRIVAL,
        " 5. Every Manager reads `docs/roles/GOVERNANCE.md` on arrival.",
        " On arrival, read `docs/roles/GOVERNANCE.md`.",
        " Read `docs/roles/GOVERNANCE.md` at the start of each session.",
        " Read `docs/roles/GOVERNANCE.md` at session start.",
        " Read `docs/roles/GOVERNANCE.md` when you arrive.",
        " Read `docs/roles/GOVERNANCE.md` first, before anything else.",
        " Read `DOCS/ROLES/GOVERNANCE.MD` too.",
        " " + CARD_POINTER,
    ):
        broken = dict(cards, manager=cards["manager"] + extra)
        assert card_problems(broken), extra
    # An unscoped step in the On arrival list, with no time word, fails too.
    assert cards["manager"].count(REPAIR_MANAGER_ARRIVAL) == 1
    listed = cards["manager"].replace(
        REPAIR_MANAGER_ARRIVAL, f"{REPAIR_MANAGER_ARRIVAL} 5. Read `docs/roles/GOVERNANCE.md`.", 1
    )
    assert "manager card has an arrival step" in card_problems(dict(cards, manager=listed))
    unscoped = cards["manager"].replace("Repair Manager: read", "Read", 1)
    assert unscoped != cards["manager"]
    assert "manager card has an arrival step" in card_problems(dict(cards, manager=unscoped))
    # The scoped line moved out of the On arrival section fails.
    moved_out = (
        cards["manager"].replace(REPAIR_MANAGER_ARRIVAL, "", 1) + " " + REPAIR_MANAGER_ARRIVAL
    )
    assert "manager card lacks the one Repair Manager arrival line" in card_problems(
        dict(cards, manager=moved_out)
    )
    # The bare file name the root GOVERNANCE.md shares fails the lander's reread check.
    bare = cards["lander"].replace(LANDER_REREAD, LANDER_REREAD.replace("docs/roles/", "", 1))
    assert "lander card lacks the reread line" in card_problems(dict(cards, lander=bare))


# ---- banned phrases in the header and stubs


def test_header_and_stubs_carry_no_who_decides_or_refusal_phrase() -> None:
    assert banned_in(_read(CLAUDE_MD), _read(GOVERNANCE)) == []


def test_a_banned_phrase_in_the_header_or_any_stub_part_fails_the_check() -> None:
    claude, gov = _read(CLAUDE_MD), _read(GOVERNANCE)
    planted = "The standing delegation governs who decides. "
    header_broken = gov.replace("This file holds", planted + "This file holds", 1)
    assert any(p.startswith("header") for p in banned_in(claude, header_broken))
    for n, anchor in (
        (1, "- **THE LANDER MAY RESOLVE"),
        (1, "The two auto-merge cases,"),
        (2, "- **The Lander may send a repair Builder"),
        (2, "**A repair Builder** fetches"),
    ):
        assert claude.count(anchor) == 1, anchor
        broken = claude.replace(anchor, planted + anchor, 1)
        assert any(p.startswith(f"stub {n}") for p in banned_in(broken, gov)), anchor
    refusal = claude.replace(
        "**A repair Builder** fetches", "Refusal-affected work. **A repair Builder** fetches", 1
    )
    assert any("Refusal-affected work" in p for p in banned_in(refusal, gov))


# ---- the doc check stays in the list


def test_this_module_runs_on_docs_only_pull_requests() -> None:
    assert _THIS in doc_guards(_read(CI))


def test_a_list_without_this_module_fails_the_check() -> None:
    ci = _read(CI).replace("\n            " + _THIS, "")
    assert _THIS not in doc_guards(ci)
    assert doc_guards(ci), "the control must still parse the list"
