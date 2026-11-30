# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The merge and repair paragraphs moved from CLAUDE.md section 5 to docs/roles/GOVERNANCE.md intact.

On 2026-11-30 (record d20261130T205934217-adcecf) the Lander's merge rules, its auto-merge
safeguards and the held-PR repair rules moved verbatim out of root ``CLAUDE.md`` section 5. Each
place they left keeps an index stub listing every moved paragraph's lead, so an existing citation
of section 5 resolves in one hop. Two ways this rots silently, each pinned here:

  1. A stub and the moved text drift apart: a lead is renamed or dropped on one side, and a reader
     following a citation lands on nothing. Both directions are checked, with a positive control.
  2. The moved text is edited while claiming to be verbatim. Its bytes are pinned to the SHA-256 of
     the original paragraphs as they stood at engine ``origin/main`` ``78963cedfe1``, so any edit to
     them must change the pin in the same commit, deliberately. The one exception is a relative
     link target rewritten to resolve from ``docs/roles/``; the check undoes it before hashing.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
CLAUDE_MD = _REPO / "CLAUDE.md"
GOVERNANCE = _REPO / "docs" / "roles" / "GOVERNANCE.md"

#: SHA-256 of the three moved blocks, concatenated in order, LF line endings, computed from
#: ``git show 78963cedfe1:CLAUDE.md``. 21612 bytes.
MOVED_SHA256 = "1be0e04f8c46e9fe9c6b5f99bb4ef6662247dd3540deff8aadc2fbd797085115"
MOVED_BLOCKS = 3
# The one byte change the move made, stated in GOVERNANCE.md's header: CLAUDE.md's relative link to
# docs/METHOD.md would resolve to docs/roles/docs/METHOD.md from the new directory.
_ORIGINAL_LINK = "[`docs/METHOD.md`](docs/METHOD.md)"
_RELINKED = "[`docs/METHOD.md`](../METHOD.md)"

_MARKER = "moved verbatim to [`docs/roles/GOVERNANCE.md`](docs/roles/GOVERNANCE.md)"
_BLOCK = re.compile(
    r"<!-- moved-verbatim:begin (\d+) -->\n(.*?)<!-- moved-verbatim:end \1 -->", re.DOTALL
)
_LIST_ITEM = re.compile(r"^(\s*)- (.+)$")
# A stub that is itself a bullet names its own lead: "- **<lead>** This bullet ...", on the
# marker's line or the one before it, however the rest of the sentence wraps.
_OUTER_LEAD = re.compile(r"^- (\*\*(?:(?!\*\*).)+\*\*) This bullet")
# How far past the marker a stub's wrapped prose may run before its list must start.
_STUB_SPAN = 12
# A moved line shorter than this may be ordinary prose CLAUDE.md legitimately repeats.
_MIN_LINE = 60
_GOV = "docs/roles/GOVERNANCE.md"
# A bold span, which may hold a single-asterisk italic such as *"Sign R1-R9"*.
_BOLD = re.compile(r"\*\*(?:(?!\*\*).)+\*\*")

#: Every lead each moved block's stub must list, exactly: each bold span, wherever it sits, and the
#: opening clause of the one paragraph that does not open in bold. A literal, not a parse: the SHA
#: pin above freezes the blocks, so these cannot change unless the pin does too.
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
    (
        "**The merge is the Lander's, and NO LABEL BLOCKS IT.**",
        "**The Lander checks for PROOF THAT CODE REVIEW RAN on the change (owner ruling 2026-09-29, "
        "in session).**",
        "**The Lander may merge when none of the open findings changes behaviour or weakens a "
        "control, or the owner has ruled that each one that does may merge, once it has named each "
        "open finding on the PR.**",
        "**Two kinds of behaviour change are the Lander's own, as class B: empower added classes 2 "
        "and 3 (owner instruction and delegation of 2026-11-28, in the Lander's chat; record "
        "d20261129T014004322-8bc82b).**",
        "**A delegated decision counts as the owner's ruling (owner ruling 2026-10-22).**",
        '**Ledger ruling R2 (owner-signed 2026-11-04, in session: *"Sign R1-R9"*) changes how the '
        "findings are filed, and the Lander reads it as setting when.**",
        "**Filing an open finding never holds the merge. A finding that goes to the owner holds the "
        "merge until the owner rules.**",
    ),
)


def _read(path: Path) -> str:
    # Text mode folds a Windows checkout's CRLF to LF, so the pin is checkout-independent.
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
        for k in (i - 1, i):
            if k >= 0 and (outer := _OUTER_LEAD.match(lines[k])):
                entries.append(outer.group(1))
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


def moved_blocks(governance: str) -> list[str]:
    return [m.group(2) for m in _BLOCK.finditer(governance)]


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


def test_governance_holds_every_moved_block() -> None:
    assert len(moved_blocks(_read(GOVERNANCE))) == MOVED_BLOCKS == len(REQUIRED_LEADS)


def _as_originally_written(moved: str) -> str:
    """Undo the one documented deviation: a link target rewritten to resolve from docs/roles/."""
    assert moved.count(_RELINKED) == 1, "the rewritten METHOD.md link is missing or doubled"
    return moved.replace(_RELINKED, _ORIGINAL_LINK)


def test_moved_text_is_byte_identical_to_the_original() -> None:
    moved = _as_originally_written("".join(moved_blocks(_read(GOVERNANCE))))
    assert hashlib.sha256(moved.encode("utf-8")).hexdigest() == MOVED_SHA256, (
        f"the moved text in {_GOV} changed. It moved verbatim, so an edit must change "
        f"MOVED_SHA256 and REQUIRED_LEADS in the same commit, deliberately, and must also correct {_GOV}'s "
        "header, which says the text was not reworded"
    )


def test_stubs_and_moved_text_index_each_other() -> None:
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    assert mismatches(claude, governance) == []


def moved_lines_still_in(claude: str, blocks: list[str]) -> list[str]:
    """Moved sentences of at least ``_MIN_LINE`` characters that CLAUDE.md still carries.

    Both sides are whitespace-folded, so a re-paste of any paragraph is caught however it is
    wrapped. A sentence that is part of a stub entry is the index itself, not a re-paste.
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


def test_the_moved_text_left_claude_md() -> None:
    assert moved_lines_still_in(_read(CLAUDE_MD), moved_blocks(_read(GOVERNANCE))) == []


def test_a_re_pasted_paragraph_fails_the_left_check() -> None:
    """Positive control: one moved paragraph pasted back into CLAUDE.md is reported."""
    blocks = moved_blocks(_read(GOVERNANCE))
    paragraph = re.split(r"\n\s*\n", blocks[1])[1]
    pasted = _read(CLAUDE_MD) + "\n" + paragraph + "\n"
    assert moved_lines_still_in(pasted, blocks), "a re-pasted moved paragraph went unreported"
    # Rewrapped to one line: the check must not depend on the original line breaks.
    rewrapped = _read(CLAUDE_MD) + "\n" + _fold(paragraph) + "\n"
    assert moved_lines_still_in(rewrapped, blocks), "a rewrapped re-paste went unreported"


def test_an_inner_lead_dropped_from_a_stub_fails_the_check() -> None:
    """Positive control: a bold ruling inside the merge bullet must keep its own stub entry."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = "**A delegated decision counts as the owner's ruling (owner ruling 2026-10-22).**"
    broken = claude.replace(f"  - {entry}\n", "")
    assert broken != claude
    assert any("has no single CLAUDE.md stub entry" in p for p in mismatches(broken, governance))


def test_a_lead_removed_from_governance_fails_the_check() -> None:
    """Positive control: the check above must fire when a moved lead disappears."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = "**The Lander may arm auto-merge in two cases (owner ruling 2026-10-07).**"
    assert entry in stub_entries(claude)
    assert governance.count(entry) == 1
    broken = governance.replace(entry, "**Auto-merge.**")
    assert any(entry in p for p in mismatches(claude, broken))


def test_a_moved_paragraph_with_no_stub_fails_the_check() -> None:
    """Positive control for the reverse direction: a moved lead with no stub entry is reported."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = "**A held PR whose author has not acknowledged the hold within 30 minutes transfers to the Repair Manager.**"
    broken = claude.replace(f"- {entry}\n", "")
    assert broken != claude
    assert any("has no single CLAUDE.md stub entry" in p for p in mismatches(broken, governance))


def test_a_truncated_stub_entry_fails_the_check() -> None:
    """Positive control: an entry must be a whole lead, not a prefix of one."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = "**A held PR whose author has not acknowledged the hold within 30 minutes transfers to the Repair Manager.**"
    broken = claude.replace(f"- {entry}\n", "- **A held PR whose author\n")
    assert broken != claude
    problems = mismatches(broken, governance)
    assert any("not an exact lead" in p for p in problems)
    assert any("has no single CLAUDE.md stub entry" in p for p in problems)


def test_a_mid_line_ruling_dropped_from_a_stub_fails_the_check() -> None:
    """Positive control: a bold ruling that opens mid-line still needs its own stub entry."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    entry = (
        "**Filing an open finding never holds the merge. A finding that goes to the owner holds the "
        "merge until the owner rules.**"
    )
    broken = claude.replace(f"  - {entry}\n", "")
    assert broken != claude
    assert any("has no single CLAUDE.md stub entry" in p for p in mismatches(broken, governance))


def test_an_entry_under_the_wrong_stub_fails_the_check() -> None:
    """Positive control: each stub indexes the block that left its place, not another one."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    held = "**A held PR whose author has not acknowledged the hold within 30 minutes transfers to the Repair Manager.**"
    arm = "- **The Lander may arm auto-merge in two cases (owner ruling 2026-10-07).**\n"
    broken = claude.replace(f"- {held}\n", "").replace(arm, arm + f"- {held}\n")
    assert broken.count(held) == 1
    assert any("not an exact lead of block 1" in p for p in mismatches(broken, governance))


def test_the_bullet_lead_is_read_however_the_stub_wraps() -> None:
    """The outer bullet's lead is found with the marker on its own line or on the bullet's."""
    claude, governance = _read(CLAUDE_MD), _read(GOVERNANCE)
    wrapped = "This bullet\n  moved verbatim to"
    assert claude.count(wrapped) == 1
    assert mismatches(claude.replace(wrapped, "This bullet moved verbatim to"), governance) == []


def unlisted_bold_leads(governance: str) -> list[str]:
    """Bold spans in a moved block that REQUIRED_LEADS does not name, so no stub must index them."""
    blocks = moved_blocks(governance)
    return [
        span
        for block, required in zip(blocks, REQUIRED_LEADS, strict=False)
        for span in _BOLD.findall(_fold(block))
        if span not in required
    ]


def test_every_bold_lead_is_in_the_literal() -> None:
    assert unlisted_bold_leads(_read(GOVERNANCE)) == []


def test_a_bold_lead_added_to_a_block_fails_the_literal_check() -> None:
    """Positive control: a new bold ruling in moved text must be added to REQUIRED_LEADS."""
    governance = _read(GOVERNANCE)
    end = "<!-- moved-verbatim:end 3 -->"
    broken = governance.replace(end, "**A new ruling binds here.**\n" + end)
    assert unlisted_bold_leads(broken) == ["**A new ruling binds here.**"]
