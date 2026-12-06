# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""CLAUDE.md's example code-review argument pins the standard to a sha and carries the brake rules.

A Builder copies that example into the code-review skill's arguments. Read from the worktree, the
standard is the branch's own copy, so a branch that edits REVIEW-STANDARDS.md would be reviewed
against its own edit; korus roles/BUILDER.md 4c states the reason. The Builder fetches and pins the
sha, so the review's read is checkable and the review itself runs no git fetch. The same line
carries the stop-at-refusal rule to every review fork and helper, and has each end its report with
a Refusals line, a silent helper being listed as not reported.

This test pins the example line's form and the Builder-side fetch instruction in the bullet around
it. It does not pin the rest of the line's wording, the list of forbidden shell forms included.
"""

from __future__ import annotations

import re
from pathlib import Path

CLAUDE_MD = Path(__file__).resolve().parents[1] / "CLAUDE.md"

# The read instruction: the standard at a pinned sha, with the command that reads it there.
_READ_AT_SHA = (
    "; read docs/REVIEW-STANDARDS.md as it stands at <sha> "
    "(run git show <sha>:docs/REVIEW-STANDARDS.md) and apply its rules."
)
_NO_FETCH = "run no git fetch"
_REFUSAL_CLAUSE = "stop that act, with no split, no reroute and no retry"
_REFUSALS_LINE = "end your report with one Refusals line: none"
# Silence from a helper is never recorded as none.
_NOT_REPORTED = "with a helper that gave no such line listed as not reported"
# What makes the rules reach every fork: who they bind, and the order to hand them on. The span
# runs to the end of the reporting clause, so a helper is told to report and not only to stop.
_BINDS_EVERY_AGENT = "Rules for you and every agent you start:"
_HAND_ON = (
    'Give each agent you start the text from "read files with Read" to "listed as not reported"'
)

# What the bullet around the example must tell the Builder to run, before each round.
_BUILDER_FETCH = "run `git fetch origin main`, then `git rev-parse origin/main`"
# The only place a bare fetch may be named in that bullet: the sentence that forbids it.
_BARE_FETCH_BAN = "Never a bare `git fetch origin`"
# The only place a remote-less fetch may be named there: the clause that keeps the review from it.
_REVIEW_RUNS_NO_FETCH = "run no `git fetch`"

# A line of the right form. The CLAUDE.md line is longer; these are the parts this test pins.
_GOOD = (
    "xhigh round-<hex> Review this branch's diff against origin/main"
    f"{_READ_AT_SHA} {_BINDS_EVERY_AGENT} {_NO_FETCH}; at any refusal, {_REFUSAL_CLAUSE}; "
    f"{_REFUSALS_LINE} (checked: own turn and each helper's report), or one entry per refusal, "
    f"{_NOT_REPORTED}. {_HAND_ON}."
)
_GOOD_BULLET = (
    "- Name [`docs/REVIEW-STANDARDS.md`](docs/REVIEW-STANDARDS.md) as an instruction. Before each\n"
    f"  round, you {_BUILDER_FETCH}. {_BARE_FETCH_BAN}: it moves every ref.\n"
    f"  `{_GOOD}`\n"
)


def _swap(text: str, old: str, new: str) -> str:
    """Replace ``old`` with ``new``, failing loudly when ``old`` is absent so no control is vacuous."""
    assert old in text, old
    return text.replace(old, new)


# The worktree copy, with no ref named.
_WORKTREE_COPY = _swap(_GOOD, _READ_AT_SHA, "; read docs/REVIEW-STANDARDS.md and apply its rules.")
# A mention of a pinned ref that does not tell the review to read the standard there.
_MENTION_ONLY = _swap(
    _GOOD,
    _READ_AT_SHA,
    "; read docs/REVIEW-STANDARDS.md and apply its rules. See <sha>:docs/REVIEW-STANDARDS.md.",
)
# The line as it stood before this rule: the review fetches, and reads an unpinned origin/main.
_REVIEW_FETCHES = (
    "xhigh round-<hex> Review this branch's diff against origin/main; "
    "read docs/REVIEW-STANDARDS.md as it stands at origin/main "
    "(run git fetch origin main, then git show origin/main:docs/REVIEW-STANDARDS.md) "
    "and apply its rules."
)
# The pinned read, but the review is still told to fetch.
_PINNED_BUT_FETCHES = _swap(_GOOD, _NO_FETCH, "run git fetch origin main first")
# The ban is there, and so is a fetch: only the no-other-fetch term catches this one.
_BAN_AND_A_FETCH = f"{_GOOD} Then run git fetch origin main."
# No word on fetching at all.
_FETCH_UNSAID = _swap(_GOOD, f"{_NO_FETCH}; ", "")
# Wrapped over two lines: the arguments are passed on one line.
_WRAPPED = _swap(_GOOD, " Rules for you", "\n  Rules for you")
_NO_REFUSAL_CLAUSE = _swap(_GOOD, _REFUSAL_CLAUSE, "report it")
_NO_REFUSALS_LINE = _swap(_GOOD, _REFUSALS_LINE, "end your report with a summary")
# A silent helper may be read as none.
_SILENCE_UNSAID = _swap(_GOOD, f", {_NOT_REPORTED}", "")
# The rules bind the reviewer alone, are never handed to the agents it starts, or are handed on
# only as far as the stop rule, so a helper is never told to report.
_BINDS_REVIEWER_ONLY = _swap(_GOOD, _BINDS_EVERY_AGENT, "Rules for you:")
_NEVER_HANDED_ON = _swap(_GOOD, "Give each agent you start", "Keep from each agent you start")
_HANDED_ON_SHORT = _swap(_GOOD, 'to "listed as not reported"', 'to "no retry"')

_WRONG_LINES = (
    _BINDS_REVIEWER_ONLY,
    _NEVER_HANDED_ON,
    _HANDED_ON_SHORT,
    _SILENCE_UNSAID,
    _WORKTREE_COPY,
    _MENTION_ONLY,
    _REVIEW_FETCHES,
    _PINNED_BUT_FETCHES,
    _BAN_AND_A_FETCH,
    _FETCH_UNSAID,
    _WRAPPED,
    _NO_REFUSAL_CLAUSE,
    _NO_REFUSALS_LINE,
)


def _example_arguments(text: str) -> list[str]:
    """Every backticked code-review argument example: a level first, then a prompt naming the file."""
    return re.findall(
        r"`((?:low|medium|high|xhigh|max|ultra) [^`]*REVIEW-STANDARDS\.md[^`]*)`", text
    )


def _line_is_sound(argument: str) -> bool:
    """The example reads the standard at a pinned sha, tells the review not to fetch, and brakes."""
    return (
        "\n" not in argument
        and _READ_AT_SHA in argument
        and _NO_FETCH in argument
        and "git fetch" not in argument.replace(_NO_FETCH, "")
        and _BINDS_EVERY_AGENT in argument
        and _REFUSAL_CLAUSE in argument
        and _HAND_ON in argument
        and _REFUSALS_LINE in argument
        and _NOT_REPORTED in argument
    )


def _example_bullets(text: str) -> list[str]:
    """Each top-level bullet that holds an example argument, with its wrapped lines joined."""
    bullets = re.split(r"(?m)^(?=- |#)", text)
    return [" ".join(bullet.split()) for bullet in bullets if _example_arguments(bullet)]


def _builder_fetch_is_sound(bullet: str) -> bool:
    """The bullet tells the Builder to fetch main alone, and names a bare fetch only to forbid it."""
    prose = bullet
    for example in _example_arguments(bullet):
        prose = prose.replace(example, "")
    # Every fetch the prose names is one of three: the Builder's own, the banned bare form inside
    # the sentence that bans it, or the review-side "run no" clause. Anything else fails.
    named = re.findall(r"`(git fetch[^`]*)`", prose)
    return (
        _BUILDER_FETCH in prose
        and len(named) == prose.count("git fetch")
        and set(named) <= {"git fetch origin main", "git fetch origin", "git fetch"}
        and named.count("git fetch origin") == prose.count(_BARE_FETCH_BAN)
        and named.count("git fetch") == prose.count(_REVIEW_RUNS_NO_FETCH)
    )


def test_the_example_pins_the_standard_and_carries_the_brake_rules() -> None:
    examples = _example_arguments(CLAUDE_MD.read_text(encoding="utf-8"))
    assert examples, "CLAUDE.md lost its code-review argument example; this test reads nothing"
    for example in examples:
        assert _line_is_sound(example), example


def test_the_bullet_tells_the_builder_to_fetch_main_alone() -> None:
    bullets = _example_bullets(CLAUDE_MD.read_text(encoding="utf-8"))
    assert bullets, "CLAUDE.md lost the bullet around its code-review example"
    for bullet in bullets:
        assert _builder_fetch_is_sound(bullet), bullet


def test_the_line_check_accepts_the_right_form_and_rejects_each_wrong_one() -> None:
    """Positive controls: each wrong form must be found as an example and then fail the check."""
    assert _example_arguments(f"`{_GOOD}`") == [_GOOD]
    assert _line_is_sound(_GOOD)
    other_level = "high Review this diff; read docs/REVIEW-STANDARDS.md and apply its rules."
    for wrong in (*_WRONG_LINES, other_level):
        assert _example_arguments(f"`{wrong}`") == [wrong]
        assert not _line_is_sound(wrong), wrong


def test_the_bullet_check_accepts_the_right_form_and_rejects_each_wrong_one() -> None:
    """Positive controls for the Builder-side text: a bare, a missing and each stray fetch."""
    good = _example_bullets(f"# Heading\n\n{_GOOD_BULLET}- Another bullet.\n")
    assert len(good) == 1
    assert "Another bullet" not in good[0]
    assert _builder_fetch_is_sound(good[0])

    bare = _swap(_GOOD_BULLET, _BUILDER_FETCH, _BUILDER_FETCH.replace("origin main`", "origin`"))
    unsaid = _swap(_GOOD_BULLET, f"you {_BUILDER_FETCH}. ", "")
    extra_bare = _swap(_GOOD_BULLET, "it moves every ref.", "so run `git fetch origin` once.")
    remote_less = _swap(_GOOD_BULLET, "it moves every ref.", "so run `git fetch` once.")
    every_remote = _swap(_GOOD_BULLET, "it moves every ref.", "so run `git fetch --all` once.")
    unquoted = _swap(_GOOD_BULLET, "it moves every ref.", "so run git fetch origin once.")
    for wrong in (bare, unsaid, extra_bare, remote_less, every_remote, unquoted):
        bullets = _example_bullets(wrong)
        assert len(bullets) == 1
        assert not _builder_fetch_is_sound(bullets[0]), wrong
