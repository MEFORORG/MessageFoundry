# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Two blocks moved from CLAUDE.md section 5 to docs/roles/GOVERNANCE.md intact; the merge bullet stayed.

On 2026-11-30 (record d20261130T205934217-adcecf) the Lander's conflict-resolution and auto-merge
paragraphs, and the held-PR repair and transfer paragraphs, moved verbatim out of root
``CLAUDE.md`` section 5. Each place they left keeps an index stub. The merge bullet under *Branch,
commit one layer, open the PR* stayed in ``CLAUDE.md``, because it holds rules that bind every seat
and every session must keep loading. The ways this rots silently, each pinned here with a control
run on a changed copy in memory:

  1. A stub and the moved text drift apart: a lead is renamed, dropped, truncated or listed at the
     wrong place, and a reader following a citation lands on nothing.
  2. The moved text, or the merge bullet that stayed, is edited while claiming to be verbatim. Both
     are pinned to SHA-256s of the text at engine ``origin/main`` ``78963cedfe1``.
  3. The move stops telling a seat its rules: the stub instruction, the repair-Builder and author
     text, the reader sentence, the card pointers or the Lander card's five safeguards go missing.
  4. The move adds a rule: text saying who decides, or the refusal section an earlier revision
     carried.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
CLAUDE_MD = _REPO / "CLAUDE.md"
GOVERNANCE = _REPO / "docs" / "roles" / "GOVERNANCE.md"
CARDS = _REPO / "docs" / "roles"
CI = _REPO / ".github" / "workflows" / "ci.yml"
_GOV = "docs/roles/GOVERNANCE.md"

#: SHA-256 of the two moved blocks, concatenated in order, LF line endings, computed from
#: ``git show 78963cedfe1:CLAUDE.md``. 11908 bytes.
MOVED_SHA256 = "02d5811a82f3d01bc74f60236cfb39413a0795325362dbb1df2868e3987f3be9"
#: SHA-256 of the merge bullet, from its "- **The merge is the Lander's" line to the line before
#: "- **A PR's merge state", LF line endings, at ``78963cedfe1``. 9704 bytes.
MERGE_BULLET_SHA256 = "57cd6d8323f584457de2aa9faa86ec9e3f68a13179f91cd54b2c541eebcad9b0"
MOVED_BLOCKS = 2

#: Every lead each moved block's stub must list, exactly: each bold span, wherever it sits, and the
#: opening clause of the one paragraph that does not open in bold. The SHA pin freezes the blocks,
#: and ``test_every_bold_lead_is_in_the_literal`` catches a bold lead this literal misses.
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

#: Text the Lander's hold of 2026-12-01 requires, quoted from it.
STUB_INSTRUCTION = (
    "**These leads are only an index. They leave out conditions and give no permission.** Before "
    "you arm auto-merge, resolve a conflict as the Lander, act on or answer a hold, send or work as "
    "a repair Builder, or transfer or take over a held PR, read all of `docs/roles/GOVERNANCE.md`. "
    "Read it again after any compaction. This applies to every seat and every PR author, including "
    "Builders, Special and sessions with no role card."
)
REPAIR_AND_AUTHOR = (
    "**A repair Builder** fetches before it pushes, never force-pushes, stops if the head moved, "
    "stops at any refusal, and makes only the fixes the hold names. **The author of a held PR** must "
    "read the full `hold-ack`, 30-minute transfer and `author-session-closed` rules there before "
    "replying."
)
READERS = (
    "The Lander, the Watchdog and every Repair Manager read this file on arrival. Anyone else reads "
    "it before doing an act listed in `CLAUDE.md` section 5's stubs. Everyone rereads it after a "
    "compaction."
)
CARD_POINTER = "Before a stub-listed act, read `docs/roles/GOVERNANCE.md`."
ARRIVAL_POINTER = "Read `docs/roles/GOVERNANCE.md` on arrival"
LANDER_SAFEGUARDS = (
    "every required context with a completed green result on the re-read head",
    "`--match-head-commit` on it",
    "its SHA posted on the PR",
    "a `merged`/`mergeQueueEntry`/`autoMergeRequest` readback",
    "a `headRefOid` check after the merge",
)
#: Phrases that would say who decides, or carry the refusal section an earlier revision added.
FORBIDDEN = ("governs who decides", "standing delegation", "Refusal-affected work")

_MARKER = "moved verbatim to [`docs/roles/GOVERNANCE.md`](docs/roles/GOVERNANCE.md)"
_BLOCK = re.compile(
    r"<!-- moved-verbatim:begin (\d+) -->\n(.*?)<!-- moved-verbatim:end \1 -->", re.DOTALL
)
_LIST_ITEM = re.compile(r"^(\s*)- (.+)$")
# A bold span, which may hold a single-asterisk italic such as *"Sign R1-R9"*.
_BOLD = re.compile(r"\*\*(?:(?!\*\*).)+\*\*")
# How far past the marker a stub's wrapped prose may run before its list must start.
_STUB_SPAN = 12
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
    """Each stub's folded text, from its marker line to the next blank line after its list."""
    lines = claude.splitlines()
    out = []
    for i, line in enumerate(lines):
        if _MARKER not in line:
            continue
        j = i
        while j < len(lines) and not _LIST_ITEM.match(lines[j]):
            j += 1
        while j < len(lines) and lines[j].strip():
            j += 1
        out.append(_fold("\n".join(lines[i:j])))
    return out


def moved_blocks(governance: str) -> list[str]:
    return [m.group(2) for m in _BLOCK.finditer(governance)]


def merge_bullet(claude: str) -> str:
    """The merge bullet as CLAUDE.md holds it, or "" when it is not there whole."""
    start = claude.find(_MERGE_START)
    end = claude.find(_MERGE_END)
    return claude[start:end] if 0 <= start < end else ""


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


def missing_told(claude: str, governance: str) -> list[str]:
    """Every required telling that is absent: stub instruction, repair text, readers."""
    problems = []
    texts = stub_texts(claude)
    for n, text in enumerate(texts, 1):
        if _fold(STUB_INSTRUCTION) not in text:
            problems.append(f"stub {n} lacks the read-the-rules instruction")
    # Directly after the repair stub's last lead.
    after_leads = _fold(f"- {REQUIRED_LEADS[1][-1]} {REPAIR_AND_AUTHOR}")
    if after_leads not in _fold(claude):
        problems.append("the repair stub lacks the repair-Builder and author text")
    if _fold(READERS) not in _fold(governance):
        problems.append(f"{_GOV} lacks the reader sentence")
    return problems


def card_problems(cards: dict[str, str]) -> list[str]:
    problems = []
    for name in ("builder", "manager", "special"):
        if CARD_POINTER not in _fold(cards[name]):
            problems.append(f"{name} card lacks the pointer")
    for name in ("lander", "watchdog"):
        if ARRIVAL_POINTER not in cards[name]:
            problems.append(f"{name} card lacks the arrival step")
    if ARRIVAL_POINTER in cards["manager"]:
        problems.append("manager card still has the arrival step")
    lander = _fold(cards["lander"])
    problems += [f"lander card lacks safeguard: {s}" for s in LANDER_SAFEGUARDS if s not in lander]
    return problems


def forbidden_in(claude: str, governance: str) -> list[str]:
    header = governance.split("<!-- moved-verbatim:begin 1 -->", 1)[0]
    places = {
        "header": _fold(header),
        **{f"stub {n}": t for n, t in enumerate(stub_texts(claude), 1)},
    }
    places["GOVERNANCE.md"] = _fold(governance)
    return [f"{where}: {p}" for where, text in places.items() for p in FORBIDDEN if p in text]


def doc_guards(ci: str) -> list[str]:
    m = re.search(r'DOC_GUARDS="([^"]+)"', ci)
    return m.group(1).split() if m else []


def _cards() -> dict[str, str]:
    return {
        n: _read(CARDS / f"{n}.card.md")
        for n in ("builder", "lander", "manager", "special", "watchdog")
    }


# ---- the pins


def test_governance_holds_every_moved_block() -> None:
    assert len(moved_blocks(_read(GOVERNANCE))) == MOVED_BLOCKS == len(REQUIRED_LEADS)


def test_moved_text_is_byte_identical_to_the_original() -> None:
    moved = "".join(moved_blocks(_read(GOVERNANCE)))
    assert hashlib.sha256(moved.encode("utf-8")).hexdigest() == MOVED_SHA256, (
        f"the moved text in {_GOV} changed. It moved verbatim, so an edit must change "
        f"MOVED_SHA256 and REQUIRED_LEADS in the same commit, deliberately, and must also correct "
        f"{_GOV}'s header, which says the text moved byte for byte"
    )


def test_the_merge_bullet_stayed_in_claude_md_verbatim() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    bullet = merge_bullet(claude)
    assert hashlib.sha256(bullet.encode("utf-8")).hexdigest() == MERGE_BULLET_SHA256
    assert _fold(bullet)[:200] not in _fold(governance)
    assert "This bullet" not in claude and claude.count(_MARKER) == MOVED_BLOCKS


def test_a_changed_merge_bullet_fails_the_pin() -> None:
    claude = _read(CLAUDE_MD)
    broken = claude.replace("NO LABEL BLOCKS IT.**", "NO LABEL BLOCKS IT, mostly.**", 1)
    assert hashlib.sha256(merge_bullet(broken).encode("utf-8")).hexdigest() != MERGE_BULLET_SHA256


# ---- the index


def test_stubs_and_moved_text_index_each_other() -> None:
    assert mismatches(_read(CLAUDE_MD), _read(GOVERNANCE)) == []


def test_every_bold_lead_is_in_the_literal() -> None:
    assert unlisted_bold_leads(_read(GOVERNANCE)) == []


def test_a_bold_lead_added_to_a_block_fails_the_literal_check() -> None:
    governance = _read(GOVERNANCE)
    end = "<!-- moved-verbatim:end 2 -->"
    broken = governance.replace(end, "**A new ruling binds here.**\n" + end)
    assert unlisted_bold_leads(broken) == ["**A new ruling binds here.**"]


def test_a_lead_removed_from_governance_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = "**The Lander may arm auto-merge in two cases (owner ruling 2026-10-07).**"
    assert governance.count(entry) == 1
    broken = governance.replace(entry, "**Auto-merge.**")
    assert any(entry in p for p in mismatches(claude, broken))


def test_a_moved_paragraph_with_no_stub_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = REQUIRED_LEADS[1][2]
    broken = claude.replace(f"- {entry}\n", "")
    assert broken != claude
    assert any("has no single CLAUDE.md stub entry" in p for p in mismatches(broken, governance))


def test_a_truncated_stub_entry_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = REQUIRED_LEADS[1][2]
    broken = claude.replace(f"- {entry}\n", "- **A held PR whose author\n")
    problems = mismatches(broken, governance)
    assert any("not an exact lead" in p for p in problems)
    assert any("has no single CLAUDE.md stub entry" in p for p in problems)


def test_an_entry_under_the_wrong_stub_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    held = REQUIRED_LEADS[1][2]
    arm = f"- {REQUIRED_LEADS[0][1]}\n"
    broken = claude.replace(f"- {held}\n", "").replace(arm, arm + f"- {held}\n")
    assert broken.count(held) == 1
    assert any("not an exact lead of block 1" in p for p in mismatches(broken, governance))


def test_the_moved_text_left_claude_md() -> None:
    assert moved_lines_still_in(_read(CLAUDE_MD), moved_blocks(_read(GOVERNANCE))) == []


def test_a_re_pasted_paragraph_fails_the_left_check() -> None:
    blocks = moved_blocks(_read(GOVERNANCE))
    paragraph = re.split(r"\n\s*\n", blocks[1])[1]
    pasted = _read(CLAUDE_MD) + "\n" + _fold(paragraph) + "\n"
    assert moved_lines_still_in(pasted, blocks), "a rewrapped re-paste went unreported"


# ---- who is told


def test_every_seat_is_still_told() -> None:
    assert missing_told(_read(CLAUDE_MD), _read(GOVERNANCE)) == []


def test_a_missing_telling_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    first = "**These leads are only an index."
    assert claude.count(first) == MOVED_BLOCKS
    no_instruction = claude.replace(first, "**These leads are an index.", 1)
    assert any("read-the-rules instruction" in p for p in missing_told(no_instruction, governance))
    no_repair = claude.replace("**A repair Builder** fetches", "**A repair Builder** may fetch")
    assert any("repair-Builder" in p for p in missing_told(no_repair, governance))
    no_readers = governance.replace("every Repair Manager", "the Repair Manager")
    assert any("reader sentence" in p for p in missing_told(claude, no_readers))


def test_every_card_carries_its_pointer_and_the_lander_its_safeguards() -> None:
    assert card_problems(_cards()) == []


def test_a_missing_pointer_or_safeguard_fails_the_card_check() -> None:
    cards = _cards()
    for name, old in (
        ("special", CARD_POINTER),
        ("lander", "`--match-head-commit`"),
        ("watchdog", ARRIVAL_POINTER),
    ):
        assert old in cards[name] or old in _fold(cards[name])
        broken = dict(cards, **{name: _fold(cards[name]).replace(old, "")})
        assert any(name in p for p in card_problems(broken)), name


# ---- no rule added


def test_no_header_or_stub_says_who_decides_and_the_refusal_section_is_gone() -> None:
    assert forbidden_in(_read(CLAUDE_MD), _read(GOVERNANCE)) == []


def test_a_who_decides_sentence_fails_the_check() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    broken = governance.replace(
        "This header adds no rule",
        "The standing delegation governs who decides. This header adds no rule",
    )
    assert forbidden_in(claude, broken)
    assert forbidden_in(claude, governance + "\n## Refusal-affected work\n")


# ---- the doc check stays in the list


def test_this_module_runs_on_docs_only_pull_requests() -> None:
    assert "tests/test_claude_md_governance_move.py" in doc_guards(_read(CI))


def test_a_list_without_this_module_fails_the_check() -> None:
    ci = _read(CI).replace("\n            tests/test_claude_md_governance_move.py", "")
    assert "tests/test_claude_md_governance_move.py" not in doc_guards(ci)
    assert doc_guards(ci), "the control must still parse the list"
