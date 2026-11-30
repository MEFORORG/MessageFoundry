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
# A stub's lead sentence may wrap; this many non-list lines may sit between it and its list.
_STUB_GAP = 3
# A moved line shorter than this may be ordinary prose CLAUDE.md legitimately repeats.
_MIN_LINE = 60


def _read(path: Path) -> str:
    # Text mode folds a Windows checkout's CRLF to LF, so the pin is checkout-independent.
    return path.read_text(encoding="utf-8")


def stub_entries(claude: str) -> list[str]:
    """Every lead listed under a stub in CLAUDE.md, in file order."""
    lines = claude.splitlines()
    entries: list[str] = []
    for i, line in enumerate(lines):
        if _MARKER not in line:
            continue
        j, gap = i + 1, 0
        while j < len(lines) and not _LIST_ITEM.match(lines[j]) and gap < _STUB_GAP:
            j, gap = j + 1, gap + 1
        first = _LIST_ITEM.match(lines[j]) if j < len(lines) else None
        assert first, f"stub at line {i + 1} lists no leads"
        # Only the stub's own list: a sibling bullet at another indent ends it.
        indent = first.group(1)
        while j < len(lines) and (m := _LIST_ITEM.match(lines[j])) and m.group(1) == indent:
            entries.append(m.group(2).strip())
            j += 1
    return entries


def moved_blocks(governance: str) -> list[str]:
    return [m.group(2) for m in _BLOCK.finditer(governance)]


def _fold(text: str) -> str:
    """Whitespace folded to single spaces, so wrapping and indent never decide a match."""
    return " ".join(text.split())


def _paragraph_leads(block: str) -> list[str]:
    """Every lead a stub must list: each paragraph's opening, and each bold span opening a line.

    List continuations and indented code are skipped. A bold span opening a line inside a long
    paragraph, such as the merge bullet's inner rulings, counts as a lead of its own.
    """
    leads = []
    for para in re.split(r"\n\s*\n", block):
        if not para.strip() or re.match(r"\d+\. ", para) or para.startswith("    "):
            continue
        lines = para.splitlines()
        leads.append(_fold(" ".join(lines[:3])).removeprefix("- "))
        for i, line in enumerate(lines[1:], 1):
            if line.lstrip().startswith("**"):
                leads.append(_fold(" ".join(lines[i : i + 3])))
    return leads


def mismatches(claude: str, governance: str) -> list[str]:
    """Every way the stubs and the moved text fail to index each other. Empty means they agree."""
    problems = []
    entries = stub_entries(claude)
    if not entries:
        problems.append("CLAUDE.md carries no stub entries")
    blocks = moved_blocks(governance)
    folded = _fold("\n".join(blocks))
    for entry in entries:
        hits = folded.count(entry)
        if hits != 1:
            problems.append(f"stub lead found {hits} times in GOVERNANCE.md, not once: {entry}")
    for block in blocks:
        for lead in _paragraph_leads(block):
            if not any(lead.startswith(e) for e in entries):
                problems.append(f"moved paragraph has no CLAUDE.md stub entry: {lead[:80]}")
    return problems


def test_governance_holds_every_moved_block() -> None:
    assert len(moved_blocks(_read(GOVERNANCE))) == MOVED_BLOCKS


def _as_originally_written(moved: str) -> str:
    """Undo the one documented deviation: a link target rewritten to resolve from docs/roles/."""
    assert moved.count(_RELINKED) == 1, "the rewritten METHOD.md link is missing or doubled"
    return moved.replace(_RELINKED, _ORIGINAL_LINK)


def test_moved_text_is_byte_identical_to_the_original() -> None:
    moved = _as_originally_written("".join(moved_blocks(_read(GOVERNANCE))))
    assert hashlib.sha256(moved.encode("utf-8")).hexdigest() == MOVED_SHA256, (
        "the moved text in docs/roles/GOVERNANCE.md changed. It moved verbatim, so an edit must "
        "change MOVED_SHA256 in the same commit, deliberately, and must also correct GOVERNANCE.md's "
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
    assert any("has no CLAUDE.md stub entry" in p for p in mismatches(broken, governance))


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
    assert any("has no CLAUDE.md stub entry" in p for p in mismatches(broken, governance))
