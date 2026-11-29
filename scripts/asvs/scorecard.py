# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""ASVS scorecard as data (ADR 0156) — derive the count, verify the evidence, fail closed.

The score used to live in prose. On 2026-08-01 one re-anchoring session re-derived the headline count
six times, found twelve residuals of record that were false at HEAD (five of them *absence* claims that
had quietly stopped being true), and found ten cells missing from an enumeration that described itself
as "arithmetic-checked and complete". That last one survived because the arithmetic closed to 345 and
closure was read as proof.

**Closure only proves the four buckets sum. It does not prove every cell landed in one.** That is the
whole reason :func:`check_completeness` exists and asserts against the corpus rather than the total.

This module is deliberately data-free: it takes the scorecard and the ASVS corpus as paths, so the
public repo can unit-test it against a fixture while the vault runs it against the real posture data
(ADR 0156 §7). It adds no dependency — ``tomllib`` is stdlib.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import io
import re
import shutil
import string
import subprocess
import sys
import tempfile
import time
import tokenize
import tomllib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Final, Literal, get_args

Verdict = Literal["pass", "partial", "fail", "na", "needs-review", "unverified"]

#: The three states of a cell's ``reviewed_by``: the key is missing, the key is a blank string, or
#: the key is the STRUCTURED table (BACKLOG #2168). Only the table records a reviewer, and not when
#: it names no reviewer with no ``review_notes``. A non-blank string was the LEGACY form; the record
#: is migrated and the loader refuses one. See :attr:`Cell.reviewer_state` and
#: :attr:`Cell.records_reviewer`.
ReviewerState = Literal["absent", "blank", "structured"]

#: What a part of a structured ``reviewed_by`` holds when the record does not show it. **Write this;
#: never reconstruct a value.** Unrecorded is not unreviewed (BACKLOG #1889, #2168).
UNRECORDED: Final[str] = "unrecorded"

#: The keys of a structured ``reviewed_by``, in the order the writer emits them. All three are
#: required and no other key is admitted: free text goes in ``review_notes`` (owner ruling
#: 2026-09-27, BACKLOG #2168).
REVIEWED_BY_KEYS: Final[tuple[str, ...]] = ("reviewer", "ref", "date")

#: The longest ``reviewer`` a structured ``reviewed_by`` admits. The ruling says SHORT, and a cap
#: is what stops a one-line legacy text being pasted into the identity slot. A Manager choice
#: (BACKLOG #2168), not an owner number: raise it in the same change as a real identity that needs it.
REVIEWER_MAX_CHARS: Final[int] = 80

#: A git object name, abbreviated or full. Lowercase only, which is how git prints one.
_REF_RE: Final[re.Pattern[str]] = re.compile(r"[0-9a-f]{7,40}")
#: The shape check runs BEFORE ``date.fromisoformat``, which also accepts ``20260927``.
_DATE_RE: Final[re.Pattern[str]] = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

#: What KIND of artifact an evidence anchor resolves INTO. Derived at check time from where the token
#: lands, never authored: it is a property of the landing site, not a judgement about the cell.
#:
#: - ``code``  — a Python file, outside every docstring and ``#`` comment.
#: - ``doc``   — a Python file, inside a docstring (the first statement of a module, class or
#:   function) or inside a ``#`` comment.
#: - ``foreign`` — not a Python file at all: ``.md``, ``.ts``, ``.js``, ``.yml``, ``.toml``, …
#:
#: **``doc`` is a LABEL, never a demotion**, and nothing here consumes it as one. The split is
#: rendered so the record stops presenting every anchor as if it were code evidence; it is
#: deliberately NOT wired into :func:`check_completeness`, into any verdict, or into the exit code.
#:
#: Measured 2026-08-09, vault ``origin/main`` 1a59e4a1's scorecard against engine tree c383eeab —
#: quoted as a (file x ref) pair because a count is a fact about one, and this programme has already
#: produced three wrong-base errors by dropping the qualifier:
#:
#: - 1,980 anchors; 1,979 located; **1,479 code, 233 doc (173 docstring + 60 comment), 267 foreign**
#:   (197 ``.md``, 17 ``.ts``, 16 ``.js``, 13 ``.yml``, 8 ``.toml``, the rest scattered).
#: - So **500 of 1,979 (25.3%) resolve into prose or a non-Python file**, which no structural or
#:   executable scheme reaches, ever.
#: - **17 of 343 evidenced cells carry NO code anchor at all** and rest entirely on documentation,
#:   which for a documentation requirement is the correct ground: 1.4.3, 2.1.2, 3.1.1, 3.5.5, 11.1.1,
#:   12.2.2, 13.1.1-13.1.4, 13.4.3, 14.1.2, 15.1.1, 15.1.2, 15.1.4, 15.2.1, 16.1.1. That figure was
#:   derived here independently and agrees exactly with the 2026-08-09 recut analysis, which is why
#:   the label is stated as a label rather than hedged.
AnchorForm = Literal["code", "doc", "foreign"]

#: Every verdict state, in the order :data:`Verdict` declares them — DERIVED from the type, never
#: retyped beside it. A hand-written second list is how the gate's summary line came to enumerate five
#: states against its own stated total of six-states-worth of cells (BACKLOG #1012): the line printed
#: `pass / partial / fail / na / unverified`, summing to 344 while stating 345, and `needs-review`
#: simply had no landing site. Deriving the enumeration from the type means a seventh verdict added to
#: :data:`Verdict` appears in every rendered breakdown on the same commit, or nothing renders at all.
VERDICT_ORDER: Final[tuple[str, ...]] = get_args(Verdict)

#: The scoring buckets. ``unverified`` is deliberately first-class (ADR 0156 §5): a cell inherited from
#: an earlier assessment and never re-read against the requirement text is NOT a Pass, and conflating
#: the two is what let ~219 unchecked verdicts hide inside a headline.
VERDICTS: Final[frozenset[str]] = frozenset(VERDICT_ORDER)

#: ASVS 5.0 defines only three verdicts — verified, exception, and non-applicable-with-rationale. The
#: strings "partially implemented" and "not implemented" appear nowhere in it, and the one prominent
#: OSS ASVS tool declines to model partial too. Everything here beyond pass/fail/na is OUR extension,
#: defined in docs/ASVS-ASSESSMENT-METHOD.md §1 — an undefined grade is one two assessors apply
#: differently, which is exactly how 11.7.1, 3.7.3 and 5.4.3 each changed verdict in a single day.
LOCAL_EXTENSION_VERDICTS: Final[frozenset[str]] = frozenset(
    {"partial", "needs-review", "unverified"}
)

#: A verdict that has actually been reached. `unverified` and `needs-review` are NOT among them:
#: the first was never re-verified against the requirement text, the second was and was left open on
#: purpose. NOTE the first is re-verification DEBT, not unassessed surface -- the earlier lineage did
#: grade those cells, against the verb as paraphrased in our own scorecards rather than against the
#: pinned text. "Never examined" overstates it and misdescribes the lineage.
DECIDED_VERDICTS: Final[frozenset[str]] = frozenset({"pass", "partial", "fail", "na"})

#: A verdict whose cell has been READ against the requirement text. Not the same set as
#: :data:`DECIDED_VERDICTS`, and the difference is `needs-review`: that cell was examined and then
#: left open on purpose, so it belongs in survey PROGRESS while staying out of the verdict counts.
#:
#: Survey progress used `DECIDED_VERDICTS` until the scorecard acquired its first `needs-review` cell
#: (11.4.4, the V7/V11 baseline sweep). The page then reported "123 of 345 read … 222 have not"
#: directly above its own table saying 221 unverified — two numbers for one quantity, on the page
#: that IS the record. The bug had been latent since the renderer was written: with zero
#: `needs-review` cells the two sets are identical, so no test and no CI run could tell them apart.
EXAMINED_VERDICTS: Final[frozenset[str]] = DECIDED_VERDICTS | {"needs-review"}

#: RETIRED 2026-08-09. There was an ``ANCHOR_WINDOW = 40`` here: a token found within 40 lines of its
#: recorded position passed silently, beyond it the anchor failed. It is gone rather than widened,
#: because measurement showed it could not do the job its docstring claimed.
#:
#: It could not disambiguate. ``check_anchors`` rejects a multi-occurrence token as AMBIGUOUS and
#: ``continue``s BEFORE any window test, so by the time a window could apply the token is unique, and a
#: unique token is located by searching for it. The window's own justification named the
#: ``UPDATE sessions SET revoked_at=`` pair, 19 lines apart — the exact case the uniqueness guard now
#: rejects first.
#:
#: What it actually did was decide, on an arbitrary threshold, which stale line numbers to keep quiet
#: about. Measured on 2026-08-09 against a green record: of 1,980 anchors, 731 (36.9%) resolved ONLY
#: because of the window, median offset 9, p90 30, MAX 39 — one line from the cliff, three days after a
#: re-anchor pass reset the whole distribution by hand-retyping 130 integers. A tolerance that is 37%
#: spent three days after a reset is not a tolerance; it is a decaying budget whose next expiry is one
#: insertion above a hot file away.
#:
#: So the line number left the decision path entirely: uniqueness locates the evidence, and the
#: recorded line is reported output that an advisory corrects. See :func:`check_anchors`.


class ScorecardError(Exception):
    """A defect in the scorecard itself — malformed, incomplete, or contradicting the corpus."""


#: The three outcomes of asking "does this anchor's token resolve in this text". Named constants
#: rather than bare strings, so a caller cannot invent a fourth by typing one wrong.
ANCHOR_GONE: Final[str] = "gone"
ANCHOR_AMBIGUOUS: Final[str] = "ambiguous"
ANCHOR_LOCATED: Final[str] = "located"


@dataclass(frozen=True)
class AnchorLocation:
    """Where an anchor's token sits in one file's text, or why it sits nowhere.

    ``start`` and ``line`` are populated only for :data:`ANCHOR_LOCATED`. A GONE or AMBIGUOUS token
    has no single landing site, so inventing a plausible-looking number for one is how a made-up
    position enters a record whose whole purpose is to not overstate itself.
    """

    status: str
    occurrences: int
    start: int | None = None
    line: int | None = None


def locate_anchor(text: str, expect: str) -> AnchorLocation:
    """THE one definition of "does this anchor resolve", shared by every tool that asks.

    Three callers ask this question and they must not answer it differently: :func:`check_anchors`
    (the gate), ``anchor_provenance.classify`` (was the line right at the recorded commit), and
    ``anchor_report`` (what did this engine change break). Before this function existed the second
    was a hand-copied mirror of the first, and its own docstring says why that is dangerous — a
    population produced by two matchers is a disagreement between the matchers, not a finding about
    the record. One function makes that failure unavailable rather than merely discouraged.

    Substring count for the uniqueness rule, and the line derived from the CHARACTER OFFSET rather
    than by scanning lines: 42 of the roughly 1,980 recorded tokens span a newline, and a per-line
    scan finds none of them.

    **A blank token locates nothing.** ``"".count("")`` is 1, so before BACKLOG #5459 an empty
    ``expect`` LOCATED, uniquely, in any empty file, and a whitespace run located wherever it
    happened to occur once; neither certified anything. Both are GONE here for every caller, and
    :func:`load_scorecard` refuses a blank one before it gets this far.
    """
    if not expect.strip():
        return AnchorLocation(ANCHOR_GONE, 0)
    occurrences = text.count(expect)
    if occurrences == 0:
        return AnchorLocation(ANCHOR_GONE, 0)
    if occurrences > 1:
        return AnchorLocation(ANCHOR_AMBIGUOUS, occurrences)
    start = text.index(expect)
    return AnchorLocation(ANCHOR_LOCATED, 1, start, text.count("\n", 0, start) + 1)


@dataclass(frozen=True)
class Anchor:
    """A claim that some token exists in the tree, at roughly a known place.

    ``sym`` and ``ctx`` are OPTIONAL and additive. ``None`` means *not asserted*; an empty string means
    *asserted to be nothing* — module level for ``sym``, unnested for ``ctx``. Those are different
    claims and a single ``str`` default would silently merge them, turning every un-backfilled anchor
    into an assertion that it sits at module level and unnested. See :func:`derive_sym_ctx`.
    """

    path: str
    line: int
    expect: str
    #: Enclosing symbol, dotted (``ClassName.method``). ``""`` = module level, ``None`` = not asserted.
    sym: str | None = None
    #: Block-node chain from the symbol inward (``Try.body``, ``Try.body>If.orelse``). ``""`` =
    #: unnested, ``None`` = not asserted.
    ctx: str | None = None


@dataclass(frozen=True)
class Absence:
    """A claim that something does NOT exist, plus the proof the search could have seen it.

    A grep naming the wrong token returns zero and reads exactly like proof — that is how five false
    absence claims survived for weeks. So an absence claim is only admissible with a
    ``positive_control`` that must still match; if the control goes quiet the search has gone blind and
    the claim is void, regardless of what the pattern returns.

    ``mutation`` closes the hole the control does not: it is the realistic REINTRODUCTION this pattern
    claims to exclude, and the pattern must actually fire on it. A whole chapter of claims was once
    authored as prose narrations of shell commands — ``"rg -n 'tar.extractall' -> exit 1 (zero hits)"``
    where the field wanted ``tar\\.extractall\\(``. The field's type is ``str`` and prose is a valid
    ``str``, so the shape permitted it and only a detector caught it. Requiring the pattern to match a
    stated reintroduction makes prose *unwritable* rather than merely detectable.

    Do NOT derive ``mutation`` from ``pattern``. A value generated from the thing it validates
    satisfies the check by construction, which would make this the most authoritative-looking vacuous
    gate in the file — the same defect class it exists to close, arriving through the fix.

    ``mutation_path`` and ``observable`` feed the ``--prove-absences`` mode (:func:`prove_absences`),
    which closes a mode the pattern check cannot see: a ``mutation`` that matches its pattern, whose
    control speaks and whose corpus is quiet, yet **changes nothing observable when applied** — a
    reintroduction raised into a swallowing handler, a field nobody reads, a flag nobody branches on.
    ``re.search(pattern, mutation)`` proves the mutation is *well-formed*; it never proves it *bites*.

    - ``mutation_path`` — the file the reintroduction lands in, relative to ``root``.
    - ``observable`` — the named artifact that must go red when the mutation is applied: a
      ``tests/test_x.py::test_y`` pytest node id. When both fields are set the mode PROVES the claim
      by execution — it runs the observable on a scratch copy of the tree (baseline must be green),
      applies the mutation, and requires the observable to FAIL (and to fail as a test failure, not a
      collection/usage error, which fails closed). When only ``mutation_path`` is set the mode falls
      back to a coarse static backstop.

    Both fields default empty, and their absence means **"not yet proven by execution"** — never
    "proven vacuous". They are opt-in per claim because a live proof spawns a pytest subprocess per
    claim; a claim with neither field is reported as SKIPPED, not failed. A pass where EVERY claim
    is skipped measured nothing, and ``--prove-absences`` exits 2 for it (BACKLOG #5461).

    Honest limits of the proving mode, stated so they are not overclaimed:

    - Application is **append-based**: the mutation text is appended to the scratch target, so it
      breaks a fixture by *redefinition shadowing*. That faithfully reddens a well-formed
      reintroduction in a fixture; it does not reproduce every in-function reintroduction a real claim
      might describe.
    - The static backstop is a **coarse same-file heuristic** — a ``raise`` in the mutation landing
      lexically in a ``try`` whose every handler swallows (bare/``Exception``, log-only body). It
      proves **nothing** in general: it cannot see a swallow in a *caller* rather than at the landing
      site, so it would miss the very cross-file instance that motivated this item. It is a screen,
      not a proof, and must not be written up as one.
    """

    pattern: str
    positive_control: str
    mutation: str
    mutation_path: str = ""
    observable: str = ""


@dataclass(frozen=True)
class Blocker:
    """Why a ``fail`` cannot be closed by our own work, and WHEN that was last actually true.

    A bare ``fail`` cannot distinguish two very different states: one we have not got to, and one no
    amount of correct code can move. Prose in ``residual`` can say which, but prose carries no date,
    so the second kind rots invisibly — the blocking condition is external and can lift without
    anyone noticing. That is not hypothetical here: the ASVS 12.1.5 retirement decision (G19,
    2026-08-11) rested on a DoH probe finding no counterparty publishing an ECHConfig, and at ruling
    time that measurement was three weeks old with **no recorded cadence for re-running it**. The one
    fact that would reverse the decision was going stale with nobody watching.

    So the unblock half is mandatory, not optional. ``unblock_signal`` states what would change in
    the world; ``unblock_probe`` is the executable procedure that detects it; ``checked_on`` is when
    that probe last ran; ``recheck_days`` is how long that answer stays good. Together they make
    staleness a computable property rather than something a reader has to notice.

    **Deliberately NOT a seventh verdict value.** A new verdict would change the denominator and
    every renderer, and every existing count in every document would silently mean something else.
    **Deliberately not ``na`` either:** ASVS 5.0 dropped 4.0's clause that let a documented exclusion
    preserve a compliance claim, so ``na`` buys nothing here and misdescribes what was assessed — the
    requirement applies, it was assessed, and it failed.

    **Honest limit, stated so it is not overclaimed:** overdue blockers are REPORTED, not enforced.
    Making a stale probe red the gate would block unrelated pull requests on a calendar date, which
    buys attention at a cost nobody agreed to. The count is printed by ``--status`` so it is visible
    where humans and CI already look. Promoting it to a hard failure is a one-line change in
    :func:`verify` and a deliberate decision, not an oversight.
    """

    #: Short slug for the external thing that blocks it, e.g. ``cpython-stdlib``, ``no-counterparty``.
    blocked_by: str
    #: Prose: why our own work cannot close it.
    reason: str
    #: The measurement or citation backing ``reason`` — not an assertion.
    evidence: str
    #: What would have to change in the world for this to become closable.
    unblock_signal: str
    #: The executable procedure that detects ``unblock_signal``. A signal nobody can test is a wish.
    unblock_probe: str
    #: ISO date ``unblock_probe`` last ran. This is the field that makes staleness computable.
    checked_on: str
    #: How many days ``checked_on`` stays good before the probe owes a re-run.
    recheck_days: int

    def days_overdue(self, today: datetime.date) -> int:
        """Days past the re-probe deadline; 0 when still current. Never negative."""
        due = datetime.date.fromisoformat(self.checked_on) + datetime.timedelta(
            days=self.recheck_days
        )
        return max(0, (today - due).days)


@dataclass(frozen=True)
class ReviewedBy:
    """The STRUCTURED ``reviewed_by``: who graded the cell, at which engine ref, on which date.

    Owner ruling 2026-09-27 (BACKLOG #2168): *"reviewed_by becomes a SHORT STRUCTURED value:
    reviewer identity, ref, date; free text moves to a separate field."* That field is
    ``review_notes``. In TOML the value is an inline table::

        reviewed_by = { reviewer = "a named pass", ref = "5ccff7cb3", date = "2026-09-24" }

    Any part may be :data:`UNRECORDED` when the record does not show it. Only
    :func:`parse_reviewed_by` builds one, so an instance is always well formed.
    """

    reviewer: str
    ref: str
    date: str

    def short(self) -> str:
        """``reviewer, ref, date`` with the ref cut to nine characters, for one table cell."""
        ref = self.ref if self.ref == UNRECORDED else self.ref[:9]
        return f"{self.reviewer}, {ref}, {self.date}"


def parse_reviewed_by(value: Mapping[str, Any], cell: object) -> ReviewedBy:
    """A structured ``reviewed_by`` table, or :class:`ScorecardError` naming ``cell`` and the fault.

    Refused: a missing key, an extra key, a non-string part, a blank or multi-line ``reviewer``, a
    ``ref`` that is not 7 to 40 lowercase hex characters, and a ``date`` that is not a real
    ``YYYY-MM-DD``. Each part may instead be the literal :data:`UNRECORDED`. ``apply.py`` calls this
    too, so the writer refuses what the loader would.
    """
    missing = [k for k in REVIEWED_BY_KEYS if k not in value]
    extra = sorted(str(k) for k in value if k not in REVIEWED_BY_KEYS)
    if missing or extra:
        raise ScorecardError(
            f"cell {cell!r}: a structured `reviewed_by` must carry exactly the keys "
            f"{list(REVIEWED_BY_KEYS)}; missing {missing}, extra {extra}. Write {UNRECORDED!r} for "
            "a part the record does not show, and put free text in `review_notes` (BACKLOG #2168)"
        )
    parts: dict[str, str] = {}
    for key in REVIEWED_BY_KEYS:
        part = value[key]
        if not isinstance(part, str):
            raise ScorecardError(
                f"cell {cell!r}: `reviewed_by.{key}` must be a string, got "
                f"{type(part).__name__} {part!r}"
            )
        parts[key] = part
    reviewer, ref, date = parts["reviewer"], parts["ref"], parts["date"]
    if not reviewer.strip() or reviewer != reviewer.strip() or not reviewer.isprintable():
        raise ScorecardError(
            f"cell {cell!r}: `reviewed_by.reviewer` must be one non-blank line with no surrounding "
            f"space, got {reviewer!r}. Write {UNRECORDED!r} if the record does not show who"
        )
    if len(reviewer) > REVIEWER_MAX_CHARS:
        raise ScorecardError(
            f"cell {cell!r}: `reviewed_by.reviewer` is {len(reviewer)} characters; an identity is "
            f"at most {REVIEWER_MAX_CHARS}. Free text belongs in `review_notes`"
        )
    # A near-miss of the sentinel would read as a real name everywhere the exact literal is special.
    for key, part in parts.items():
        if part != UNRECORDED and part.casefold() == UNRECORDED:
            raise ScorecardError(
                f"cell {cell!r}: `reviewed_by.{key}` is {part!r}; the literal is {UNRECORDED!r}, "
                "lowercase, exactly"
            )
    if ref != UNRECORDED and not _REF_RE.fullmatch(ref):
        raise ScorecardError(
            f"cell {cell!r}: `reviewed_by.ref` must be a git commit id of 7 to 40 lowercase hex "
            f"characters, or {UNRECORDED!r}; got {ref!r}"
        )
    if date != UNRECORDED:
        try:
            if not _DATE_RE.fullmatch(date):
                raise ValueError(date)
            datetime.date.fromisoformat(date)
        except ValueError as exc:
            raise ScorecardError(
                f"cell {cell!r}: `reviewed_by.date` must be a real date written YYYY-MM-DD, or "
                f"{UNRECORDED!r}; got {date!r}"
            ) from exc
    return ReviewedBy(reviewer=reviewer, ref=ref, date=date)


@dataclass(frozen=True)
class Cell:
    id: str
    level: int
    verdict: Verdict
    residual: str = ""
    posture: str = "single"
    last_verified: str = ""
    verified_at: str = ""
    #: ``None`` means the KEY is absent from the cell; ``""`` or whitespace means the key is present
    #: but blank. The two used to arrive as one empty string, so the verifier could not tell them
    #: apart. See :attr:`reviewer_state` (BACKLOG #1889).
    #:
    #: A :class:`ReviewedBy` is the structured form. A ``str`` is only ever BLANK: a non-blank one
    #: is the retired legacy free-text form, and :meth:`__post_init__` refuses it (BACKLOG #2168).
    reviewed_by: str | ReviewedBy | None = None
    #: Free text about the review, which the legacy ``reviewed_by`` string used to carry. ``None``
    #: when the key is absent. Read and carried; no gate reads it (BACKLOG #2168).
    review_notes: str | None = None
    #: Owner has closed this cell: it is excluded from surveys, sweeps and rescores, and the loader
    #: refuses it if the verdict has moved off the pin recorded alongside. Modelled on the Cell rather
    #: than left as loose TOML so the renderer can surface it — a closure nobody can see is one a pass
    #: will walk straight past, which is how this cell moved four times in eighteen days.
    decision_closed: bool = False
    decision_closed_on: str = ""
    decision_closed_by: str = ""
    #: Set when this cell's verdict is held down by something outside the project's control. See
    #: :class:`Blocker` — the point of it is the re-probe cadence, not the excuse.
    blocker: Blocker | None = None
    evidence: tuple[Anchor, ...] = ()
    absence: tuple[Absence, ...] = ()

    def __post_init__(self) -> None:
        # The loader refuses the legacy form before it gets here, with the same message. This is
        # the backstop for a Cell built in code, so no caller can hold the retired state.
        if isinstance(self.reviewed_by, str) and self.reviewed_by.strip():
            raise ScorecardError(_legacy_reviewed_by_refusal(self.id))

    @property
    def is_inherited(self) -> bool:
        """A verdict carried from an earlier assessment, never re-read against the requirement text."""
        return self.verdict == "unverified" or not self.last_verified

    @property
    def reviewer_state(self) -> ReviewerState:
        """Whether the record names who reviewed this cell: key absent, key blank, or the
        structured table (BACKLOG #2168).

        Classified on the STRUCTURAL fact, not on truthiness. A truthiness test folds absent and
        blank into one bucket and reports the right total only while blank happens to be zero,
        which is the state the live record was in when BACKLOG #1889 measured it.

        **Absent or blank means the review is UNRECORDED, not that no review happened.** The record
        cannot say which, and nothing that prints this state may word it as "unreviewed".
        """
        if self.reviewed_by is None:
            return "absent"
        if isinstance(self.reviewed_by, ReviewedBy):
            return "structured"
        return "blank"

    @property
    def names_no_reviewer(self) -> bool:
        """A structured ``reviewed_by`` whose ``reviewer`` is :data:`UNRECORDED`, with no non-blank
        ``review_notes`` behind it. Well formed, and it records nobody (BACKLOG #2168)."""
        return (
            isinstance(self.reviewed_by, ReviewedBy)
            and self.reviewed_by.reviewer == UNRECORDED
            and not (self.review_notes or "").strip()
        )

    @property
    def records_reviewer(self) -> bool:
        """The record names a reviewer. The gate reads this, never one state.

        True for a structured table unless :attr:`names_no_reviewer`. The migration moved legacy
        text into ``review_notes``, so a table with notes passes exactly as its legacy string did;
        an all-unrecorded table with nothing behind it is treated like an absent key (BACKLOG #2168).
        """
        return self.reviewer_state == "structured" and not self.names_no_reviewer


@dataclass
class Findings:
    """What a verification pass found. Empty ``problems`` is the only pass condition."""

    problems: list[str] = field(default_factory=list)
    #: Reported, never fatal. A UNIQUE evidence token that merely MOVED is not a broken claim — see
    #: :func:`check_anchors`. These still print, because letting them accumulate silently is how the
    #: recorded line numbers rot; they just do not red the gate.
    advisories: list[str] = field(default_factory=list)
    #: The SAME advisories, counted by PRODUCER. This list holds many different facts and the summary
    #: line used to divide its LENGTH by an anchor count while calling the result "anchors carrying a
    #: stale line number". Only one producer means that.
    #:
    #: One anchor can contribute THREE (line drift, then a sym mismatch, then a ctx mismatch), and
    #: :func:`prove_absences` contributes a scratch-tree advisory that is not about an anchor at all,
    #: so the ratio was not merely imprecise — it could exceed 100%. Driven with a single well-formed
    #: anchor whose line number was CORRECT, the sentence printed ``2 of 1 anchors (200.0%)``.
    #:
    #: Measured 2026-08-18 against the live record: injecting ONE wrong ``sym`` moved the printed
    #: sentence from 183 to **184 of 2090 anchors carry a stale line number** while 183 still did.
    #: The 184th was a displacement, which is a different fact about a different property, and the
    #: label absorbed it silently.
    #:
    #: **The defect is invisible exactly when the data is clean.** With zero sym/ctx mismatches on the
    #: record the length and the line-drift count coincide, so no test over real data and no green CI
    #: run can tell them apart — the same shape as the anchor denominators, which agree at 2,090 only
    #: while GONE and AMBIGUOUS are both zero. Keys include at least ``line``, ``sym``, ``ctx``,
    #: ``unparseable``, ``scratch``, ``reviewer`` (a stale exception entry, BACKLOG #1889), and the
    #: absence-claim producers ``view-inert``, ``view-blind`` and ``view-undetermined`` (BACKLOG
    #: #2210) and ``unread-path``, which are not about an anchor either.
    #:
    #: **Never append to :attr:`advisories` directly — call :meth:`advise`.** The counter and the list
    #: are two records of one event, and the pairing is what the summary divides by. Five call sites
    #: maintaining it by hand is five chances to add a sixth that forgets, which would print a
    #: too-LOW stale count with no error, no traceback and nothing that goes red.
    advisory_kinds: Counter[str] = field(default_factory=Counter)
    checked_anchors: int = 0
    #: The POPULATION of absence claims a pass looked at. Set by BOTH :func:`check_absences` and
    #: :func:`prove_absences` — the two passes read the same population, and without it neither one's
    #: outcome counters can be reconciled against anything. A run that scanned 276 claims and a run
    #: that scanned zero otherwise print counter sets that look equally plausible.
    checked_absences: int = 0
    skipped_anchors: int = 0
    #: Derived :data:`AnchorForm` of every anchor that LOCATED, plus an ``undetermined`` bucket for a
    #: Python file that would not parse or tokenize. Anchors that did not locate (GONE or AMBIGUOUS)
    #: are absent from this counter entirely — there is no landing site to classify — so its total is
    #: ``checked_anchors`` minus those, and the summary prints both numbers rather than either alone.
    anchor_forms: Counter[str] = field(default_factory=Counter)
    #: Anchors carrying a ``sym`` or a ``ctx``, so the summary can say how much of the record the
    #: structural check actually reached. Backfill is Stream D's; until it lands this is small, and a
    #: check that silently covers 3 of 1,980 anchors while printing like a whole-corpus result is the
    #: exact overstatement this pass has been correcting everywhere else.
    checked_sym_ctx: int = 0
    #: Populated only by :func:`prove_absences`. ``proved_absences`` counts claims whose observable
    #: went red under the applied mutation (a live proof); ``static_screened`` counts claims that took
    #: the static backstop (a screen, not a proof); ``skipped_absences`` counts claims carrying no
    #: ``mutation_path`` (nothing to apply).
    #:
    #: **These three do NOT sum to the population, and that is why ``checked_absences`` above must be
    #: printed beside them.** The arithmetic that closes is::
    #:
    #:     checked_absences - proved_absences - static_screened - skipped_absences
    #:         == claims that ended in a problem-only branch
    #:
    #: A PROBLEM-ONLY BRANCH raises a problem and increments no counter at all. There are at least
    #: these, in the order :func:`_prove_one` can reach them — a ``mutation_path`` that escapes
    #: the tree, one that is not a file, a mutation that is not valid Python, a mutation with an
    #: accessor decorator read from what the screen sees is not a property, a mutation that
    #: redefines a symbol with a signature the target does not declare (those three are
    #: :func:`_screen_mutation`, and the reason a refusal is problem-only rather than counted is
    #: argued there), a baseline that is not green, a scratch target that did not restore after the
    #: mutated run, an UNPROVEN mutated-green, and a mutated run that errored rather than failed.
    #:
    #: **The identity does not depend on that list.** It holds for any number of problem-only
    #: branches, which is what makes it safe to add one. It is asserted by
    #: ``test_prove_absences_counters_close_against_the_population``, which computes BOTH sides from a
    #: real run rather than checking the left side against a typed-in constant.
    #:
    #: Note that ``len(problems)`` is NOT the right-hand side: a SUSPECT finding rides along with a
    #: claim already counted in ``static_screened``, so problems and claims are different populations.
    proved_absences: int = 0
    static_screened: int = 0
    skipped_absences: int = 0

    def advise(self, kind: str, message: str) -> None:
        """Record an advisory AND what produced it, in one act that cannot half-happen.

        The list and the counter are two records of one event. Appending to one by hand and
        incrementing the other by hand is a pairing maintained by discipline, and the failure is
        silent in the direction that matters: an untagged advisory still prints its own DRIFT line,
        so the run looks complete while the summary divides by a numerator that is too low.
        """
        self.advisory_kinds[kind] += 1
        self.advisories.append(message)

    @property
    def located_anchors(self) -> int:
        """Anchors that resolved to a landing site, so they COULD carry a line-drift advisory.

        Single-sourced because it is printed twice on two streams — :func:`form_summary` says
        "anchor(s) that located" on stdout, the stale-line sentence divides by it on stderr. Derived
        twice, a future bucket in :attr:`anchor_forms` that is not a located anchor moves one of them
        and not the other, both stay self-consistent, and nothing compares them. That is the shape
        this whole change exists to close, so it must not be reintroduced one level up.
        """
        return self.anchor_forms.total()

    @property
    def ok(self) -> bool:
        return not self.problems


def corpus_digest(path: Path) -> str:
    """SHA-256 of the corpus file, so the pin is checkable rather than asserted.

    The corpus MUST come from the tagged ``v5.0.0_release`` asset. ``master`` is the bleeding-edge
    branch and a rolling "latest" release republishes identical filenames, so an unpinned fetch moves
    versions silently. Our first corpus was fetched from ``master`` and happened to be byte-identical
    to the release — luck, not method, which is why this is now recorded and verified.
    """
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus(path: Path) -> dict[str, int]:
    """Map ``req_id`` (V-stripped) to level, from the OWASP ASVS 5.0.0 flat JSON.

    The corpus is the external anchor. Before it was held, every verdict in this project reasoned from
    the requirement verb *as paraphrased in our own scorecards* — a closed loop that produced a cell
    scored against a requirement ASVS had deleted.
    """
    import json

    if not path.is_file():
        raise ScorecardError(
            f"ASVS corpus not found at {path} — cannot check completeness without it"
        )
    raw: Any = json.loads(path.read_text(encoding="utf-8"))
    reqs = raw["requirements"] if isinstance(raw, dict) else raw
    return {str(r["req_id"]).lstrip("V"): int(r["L"]) for r in reqs}


def _text_field(raw: dict[str, Any], key: str, meaning: str = "") -> str | None:
    """``None`` for an absent key, else the string. A non-string is refused rather than coerced,
    because ``str(false)`` or ``str([])`` would read as a value. ``meaning`` follows "must be a
    string" in the refusal."""
    if key not in raw:
        return None
    value = raw[key]
    if not isinstance(value, str):
        raise ScorecardError(
            f"cell {raw.get('id')!r}: `{key}` must be a string{meaning}, "
            f"got {type(value).__name__} {value!r}"
        )
    return value


def _name_field(raw: dict[str, Any], key: str) -> str | None:
    """:func:`_text_field` for the two fields the reviewer gate reads as naming a person or pass,
    ``reviewed_by`` and ``decision_closed_by``, where a coerced non-string would pass the gate
    (BACKLOG #1889)."""
    return _text_field(raw, key, " naming who graded or settled the cell")


def _legacy_reviewed_by_refusal(cell: object) -> str:
    """The one message for the retired legacy form, at load and on a Cell built in code."""
    return (
        f"cell {cell!r}: a legacy plain-string `reviewed_by` is refused now the record is migrated "
        "(BACKLOG #2168). Write the structured form, reviewed_by = { reviewer, ref, date }, and "
        "put any free text in review_notes"
    )


def _reviewed_by_field(raw: dict[str, Any]) -> str | ReviewedBy | None:
    """``reviewed_by`` as the record may hold it (BACKLOG #2168).

    A TABLE is the structured form, refused unless :func:`parse_reviewed_by` accepts it. A BLANK
    string loads, so the reviewer gate can tell it from an absent key. A non-blank string is the
    retired legacy form and is refused here, at load, like a malformed table. Anything else is
    refused for the reason :func:`_name_field` gives.
    """
    value = raw.get("reviewed_by")
    if isinstance(value, dict):
        return parse_reviewed_by(value, raw.get("id"))
    if "reviewed_by" in raw and not isinstance(value, str):
        raise ScorecardError(
            f"cell {raw.get('id')!r}: `reviewed_by` must be a structured "
            f"{{ reviewer, ref, date }} table or a blank string, got {type(value).__name__} "
            f"{value!r}"
        )
    if isinstance(value, str) and value.strip():
        raise ScorecardError(_legacy_reviewed_by_refusal(raw.get("id")))
    return _name_field(raw, "reviewed_by")


def _refuse_type(where: str, key: str, want: str, value: object) -> ScorecardError:
    """The refusal for a TOML value of the wrong type. It names the type, never the value, so a
    mistyped field holding record text does not echo that text (BACKLOG #5457, #5462)."""
    return ScorecardError(f"{where}: `{key}` must be {want}, got {type(value).__name__}")


def _str(raw: Mapping[str, Any], key: str, where: str, default: str | None = None) -> str:
    """A string field. ``default`` None makes it required. Never ``str()``-coerced: ``str(false)``
    is the truthy ``"False"`` and ``str(1)`` is a non-blank rationale (BACKLOG #5457)."""
    if key not in raw:
        if default is None:
            raise ScorecardError(f"{where}: `{key}` is required")
        return default
    value = raw[key]
    if not isinstance(value, str):
        raise _refuse_type(where, key, "a string", value)
    return value


def _int(raw: Mapping[str, Any], key: str, where: str) -> int:
    """A required integer. A bool is refused although Python counts it an int, and so is a float or
    a numeric string, which ``int()`` would have truncated or parsed (BACKLOG #5457)."""
    if key not in raw:
        raise ScorecardError(f"{where}: `{key}` is required")
    value = raw[key]
    if not isinstance(value, int) or isinstance(value, bool):
        raise _refuse_type(where, key, "an integer", value)
    return value


def _tables(raw: Mapping[str, Any], key: str, where: str) -> list[dict[str, Any]]:
    """An array of tables, empty when absent. Anything else is refused rather than iterated."""
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(t, dict) for t in value):
        raise _refuse_type(where, key, "an array of tables", value)
    return value


def _regex(raw: Mapping[str, Any], key: str, where: str) -> str:
    """A required regular expression that compiles and cannot match the empty string or a run of
    lone characters.

    A pattern that matches the empty string matches EVERY text. As a ``positive_control`` that makes
    the BLIND check unable to fire, because the control is sighted in any corpus at all; as a
    ``pattern`` it makes the claim false everywhere and its mutation check vacuous. A pattern that
    does not compile used to escape as ``re.error`` from the check that first used it (BACKLOG #5457).
    """
    value = _str(raw, key, where)
    if not value.strip():
        raise ScorecardError(f"{where}: `{key}` is blank, so it names nothing to search for")
    # Each handler keeps only a content-free detail and the refusal is raised after the `try`:
    # `re.error` holds the pattern on `.pattern`, and a raise inside the handler, even `from None`,
    # would leave it reachable on `__context__`.
    compiled: re.Pattern[str] | None = None
    detail = ""
    try:
        compiled = re.compile(value)
    except re.error as exc:
        # The position, not `exc.msg`: the message can quote the pattern, a group name for one.
        detail = "" if exc.pos is None else f" (error at character {exc.pos})"
    except OverflowError:
        # `re.compile` raises this, not `re.error`, for a repeat count past the engine's limit.
        detail = " (a repeat count is too large)"
    except RecursionError:
        # Deep nesting exhausts the parser's recursion instead of raising `re.error`.
        detail = " (it nests too deeply)"
    if compiled is None:
        raise ScorecardError(f"{where}: `{key}` is not a valid regular expression{detail}")
    # The empty string, then single characters. A pattern that matches more than one LONE character
    # -- `.`, `\w`, `\b`, a lookahead, a character class -- is sighted in almost any file, which is
    # the same blindness by another route. A one-character literal still loads: it is a token,
    # however short, and the test fixtures use them.
    # A set: `string.printable` already holds "\n", so a tuple adding it again would count a
    # newline-only pattern twice and refuse it as if it matched two characters.
    singles = sum(compiled.search(c) is not None for c in set(string.printable))
    if compiled.search("") is not None or singles > 1:
        raise ScorecardError(
            f"{where}: `{key}` matches the empty string or many single characters, so it matches "
            "almost every text and can never go quiet. Name a token that must actually be present"
        )
    return value


def load_scorecard(path: Path, *, historical: bool = False) -> list[Cell]:
    """The record's cells, refusing anything malformed.

    ``historical`` is for a tool that reads the record for something other than its reviewers,
    such as anchors, and so must also read an OLD copy out of git history that predates the
    ``reviewed_by`` migration (BACKLOG #2168). It admits a legacy plain string by moving its text
    into ``review_notes`` (unless the cell already has non-blank notes) and leaving ``reviewed_by``
    absent, so the cell reads as recording no reviewer rather than as a structured value nobody
    wrote. **Never pass it when verifying, rendering or reporting status**: those read reviewers.
    """
    if not path.is_file():
        # Fail closed, never skip (ADR 0156 §6). Skipping is exactly what the doc-drift guards do
        # today, and it is why a green CI proves nothing about these documents.
        raise ScorecardError(
            f"scorecard not found at {path} — refusing to report a pass on a missing file"
        )
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    cells: list[Cell] = []
    for n, raw in enumerate(_tables(data, "cell", "the scorecard")):
        # The refusals that use `where` name the cell by its POSITION, never by its id or any other
        # value it holds: the message reaches a CI log, and the record's content is private. The
        # older refusals below, the verdict one among them, still format the raw id; this does not
        # cover them.
        where = f"cell[{n}]"
        legacy = raw.get("reviewed_by")
        if historical and isinstance(legacy, str) and legacy.strip():
            raw = {k: v for k, v in raw.items() if k != "reviewed_by"}
            notes = raw.get("review_notes")
            # A blank `review_notes` would otherwise swallow the text; a non-string one is left
            # alone for `_text_field` to refuse.
            if notes is None or (isinstance(notes, str) and not notes.strip()):
                raw["review_notes"] = legacy
        verdict = _str(raw, "verdict", where, "").lower()
        if verdict not in VERDICTS:
            raise ScorecardError(
                f"cell {raw.get('id')!r}: verdict {verdict!r} not one of {sorted(VERDICTS)}"
            )
        # Every scalar is read TYPED, never `str()`-coerced: `residual = 1` used to pass the `na`
        # rationale check below as "1", `last_verified = false` read as the truthy "False", and
        # `decision_closed = "true"` skipped the closure pin (BACKLOG #5457).
        cell_id = _str(raw, "id", where)
        level = _int(raw, "level", where)
        residual = _str(raw, "residual", where, "")
        decision_closed = raw.get("decision_closed", False)
        if not isinstance(decision_closed, bool):
            raise _refuse_type(where, "decision_closed", "true or false", decision_closed)
        # ASVS 5.0's assessment chapter is "should" throughout with exactly ONE "must": a
        # non-applicable requirement must be noted with its reason. So an `na` without a rationale is
        # not a lax entry — it is the single thing the standard actually requires, omitted.
        if verdict == "na" and not residual.strip():
            raise ScorecardError(
                f"cell {raw.get('id')!r}: verdict 'na' requires a written rationale in `residual` — "
                "recording the reason for non-applicability is the one MUST in ASVS 5.0's assessment "
                "chapter (docs/ASVS-ASSESSMENT-METHOD.md §1)"
            )
        # A cell the OWNER has closed is not re-scorable by a survey, sweep or agent. The stop was
        # written in prose first and prose is not a gate: the reason this cell needed closing at all
        # is that four different passes each believed they were doing careful work, and a rationale
        # they could read was never what stopped them. `decision_closed_verdict` pins the verdict as
        # of the ruling, so a later verdict change is DETECTABLE rather than merely discouraged.
        #
        # Deliberately not a warning. The cost of a false stop is one conversation with the owner; the
        # cost of a silent re-score is a posture document that disagrees with the record and is
        # discovered months later by a reader — which has already happened here, four times in
        # eighteen days on the one cell this rule was written for.
        decision_closed_on = _str(raw, "decision_closed_on", where, "")
        if decision_closed:
            pinned = _str(raw, "decision_closed_verdict", where, "").lower()
            if not pinned:
                raise ScorecardError(
                    f"cell {raw.get('id')!r}: `decision_closed = true` without "
                    "`decision_closed_verdict` — the pin is what makes the closure checkable, so a "
                    "closure without one is a comment, not a control"
                )
            if verdict != pinned:
                raise ScorecardError(
                    f"cell {raw.get('id')!r}: verdict is {verdict!r} but this cell is CLOSED at "
                    f"{pinned!r} (`decision_closed = true`, closed "
                    f"{raw.get('decision_closed_on', 'date not recorded')} by "
                    f"{raw.get('decision_closed_by', 'owner')}). Re-scoring a closed cell needs an "
                    "explicit owner instruction — not a sweep's own judgement. If you hold one, move "
                    "the pin in the SAME commit and say so in the message; if you do not, revert the "
                    "verdict. See `decision_reopen_requires` on the cell"
                )
        absences: list[Absence] = []
        for i, a in enumerate(_tables(raw, "absence", where)):
            at = f"{where} absence[{i}]"
            if not _str(a, "mutation", at, "").strip():
                raise ScorecardError(
                    # NO LITERAL CODE EXAMPLE HERE. This module is inside the corpus that absence
                    # patterns are searched over, so an illustrative call in this string becomes a
                    # real corpus hit and reads as FALSE. The first draft used one and broke two
                    # live claims (5.2.5, 5.3.3) the moment they were backfilled: the guidance for
                    # a check contaminated the check. The Absence docstring carries the example in
                    # escaped-regex form, which cannot self-match. Since BACKLOG #2040 the PATTERN
                    # reads scripts/ with strings blanked, but the positive CONTROL still reads this
                    # file raw, so a literal here can still make a blind control look sighted.
                    f"cell {raw.get('id')!r}: absence claim {a.get('pattern')!r} has no `mutation` — "
                    "state the realistic reintroduction this pattern excludes, so the pattern can "
                    "be proved capable of firing. Author it from what the code would look like if "
                    "the thing came back; do NOT derive it from the pattern, which makes the check "
                    "vacuous. See the Absence docstring for a worked example"
                )
            absences.append(
                Absence(
                    pattern=_regex(a, "pattern", at),
                    positive_control=_regex(a, "positive_control", at),
                    # No default. A missing mutation must be authored, not inferred — see the
                    # Absence docstring on why deriving one from the pattern is worse than none.
                    mutation=_str(a, "mutation", at),
                    # Optional, and deliberately NOT refused at load. A hard requirement here would
                    # void every already-authored absence claim (none carry these yet), and their
                    # re-authoring is out of this script's reach (ADR 0156 §7). Absent means "not
                    # yet proven by execution", surfaced by --prove-absences, not "proven vacuous".
                    mutation_path=_str(a, "mutation_path", at, ""),
                    observable=_str(a, "observable", at, ""),
                )
            )
        # A blocker record is admissible ONLY as a complete set. A partial one -- a reason with no
        # probe, or a probe with no date -- reads as diligence and carries none: it is exactly the
        # "compensating control resting on a false premise" shape, arriving through the fix. So every
        # field is required and typed: a mistyped one used to be `str()`- or `int()`-coerced, so an
        # integer `20260801` passed the date check and `"30"` passed as a cadence (BACKLOG #5457).
        blocker: Blocker | None = None
        if (rb := raw.get("blocker")) is not None:
            if not isinstance(rb, dict):
                raise _refuse_type(where, "blocker", "a table", rb)
            if verdict != "fail":
                raise ScorecardError(
                    f"cell {raw.get('id')!r}: a `blocker` is only meaningful on verdict 'fail' (got "
                    f"{verdict!r}). A blocked PARTIAL is a real thing, but admitting one here needs "
                    "its own ruling -- widening this is a decision, not a default"
                )
            text_keys = (
                "blocked_by",
                "reason",
                "evidence",
                "unblock_signal",
                "unblock_probe",
                "checked_on",
            )
            missing = [k for k in (*text_keys, "recheck_days") if k not in rb]
            missing += [k for k in text_keys if isinstance(rb.get(k), str) and not rb[k].strip()]
            if missing:
                raise ScorecardError(
                    f"cell {raw.get('id')!r}: `blocker` is missing {missing} -- a partial blocker "
                    "record is a comment, not a control. The unblock half is the whole point: a "
                    "signal nobody can probe, or a probe with no date, cannot go stale visibly"
                )
            text: dict[str, str] = {}
            for k in text_keys:
                if not isinstance(value := rb[k], str):
                    raise _refuse_type(where, f"blocker.{k}", "a string", value)
                text[k] = value
            checked_on = text["checked_on"]
            # The shape check runs first: `fromisoformat` also accepts `20260801`.
            is_date = _DATE_RE.fullmatch(checked_on) is not None
            if is_date:
                try:
                    datetime.date.fromisoformat(checked_on)
                except ValueError:
                    is_date = False
            if not is_date:
                # The value is not echoed: a refusal names the field, never the record's text. It is
                # raised outside the handler, because `fromisoformat`'s message can quote the value
                # and a raise inside it, even `from None`, would keep that on `__context__`.
                raise ScorecardError(
                    f"{where}: `blocker.checked_on` must be an ISO date, a real one written "
                    "YYYY-MM-DD"
                )
            recheck_days = rb["recheck_days"]
            if not isinstance(recheck_days, int) or isinstance(recheck_days, bool):
                raise _refuse_type(where, "blocker.recheck_days", "an integer", recheck_days)
            if recheck_days < 1:
                raise ScorecardError(
                    f"cell {raw.get('id')!r}: `blocker.recheck_days` must be >= 1; a cadence of "
                    "zero or less never comes due, which is the same as having none"
                )
            # The deadline `Blocker.days_overdue` computes must be a date, or every reader of the
            # record that renders it stops on OverflowError instead of naming the field.
            try:
                datetime.date.fromisoformat(checked_on) + datetime.timedelta(days=recheck_days)
            except OverflowError:
                raise ScorecardError(
                    f"{where}: `blocker.recheck_days` puts the next re-probe past the last date "
                    "the calendar can hold, so it never comes due"
                ) from None
            blocker = Blocker(
                blocked_by=text["blocked_by"],
                reason=text["reason"],
                evidence=text["evidence"],
                unblock_signal=text["unblock_signal"],
                unblock_probe=text["unblock_probe"],
                checked_on=checked_on,
                recheck_days=recheck_days,
            )
        evidence: list[Anchor] = []
        for i, e in enumerate(_tables(raw, "evidence", where)):
            at = f"{where} evidence[{i}]"
            # An anchor names a token, at a line, in a file under the engine root. A blank token
            # located in any empty file, and a `..` or absolute path read a file outside the tree
            # being measured, so each is refused here rather than resolved (BACKLOG #5459).
            anchor_path = _str(e, "path", at)
            # Printable too: a NUL makes `Path.resolve` raise ValueError on POSIX, which stopped
            # check_anchors on the class name instead of naming the field.
            if (
                not anchor_path.strip()
                or not anchor_path.isprintable()
                or not _is_within_tree(anchor_path)
            ):
                raise ScorecardError(
                    f"{at}: `path` must be a non-empty, printable path relative to the engine "
                    "root, with no drive, no leading separator and no `..`"
                )
            line = _int(e, "line", at)
            if line < 1:
                raise ScorecardError(f"{at}: `line` must be 1 or more; lines are numbered from 1")
            expect = _str(e, "expect", at)
            if not expect.strip():
                raise ScorecardError(
                    f"{at}: `expect` is blank, so it names no token and cannot certify anything"
                )
            evidence.append(
                Anchor(
                    path=anchor_path,
                    line=line,
                    expect=expect,
                    # Absent stays None, deliberately: an empty string is the assertion "module
                    # level" / "unnested", so defaulting to it would turn every un-backfilled anchor
                    # into that claim overnight and light up every anchor that is legitimately
                    # inside a function.
                    sym=_str(e, "sym", at) if "sym" in e else None,
                    ctx=_str(e, "ctx", at) if "ctx" in e else None,
                )
            )
        cells.append(
            Cell(
                id=cell_id,
                level=level,
                verdict=verdict,  # type: ignore[arg-type]
                blocker=blocker,
                residual=residual,
                posture=_str(raw, "posture", where, "single"),
                decision_closed=decision_closed,
                decision_closed_on=decision_closed_on,
                decision_closed_by=_name_field(raw, "decision_closed_by") or "",
                last_verified=_str(raw, "last_verified", where, ""),
                verified_at=_str(raw, "verified_at", where, ""),
                # Membership, not `.get(..., "")`: TOML has no null, so `in` is the only way to keep
                # an absent key distinguishable from a blank one (BACKLOG #1889).
                reviewed_by=_reviewed_by_field(raw),
                review_notes=_text_field(raw, "review_notes"),
                evidence=tuple(evidence),
                absence=tuple(absences),
            )
        )
    return cells


def count(cells: list[Cell]) -> Counter[str]:
    """The count is COMPUTED. No document states one; documents render this (ADR 0156 §2)."""
    return Counter(c.verdict for c in cells)


def verdict_breakdown(cells: list[Cell]) -> tuple[list[tuple[str, int]], int]:
    """Every verdict state with its count, plus the total those counts must close to.

    **The one place a rendered distribution is assembled**, because two places is how the gate's
    summary and ``--status`` came to disagree: the summary enumerated five states (BACKLOG #1012) and
    ``--status`` six, over the same population, in the same module. Both now call this.

    The reconciliation is not decorative and it is not an ``assert`` (which ``-O`` deletes): the
    components come from a :class:`Counter` keyed on whatever verdict each cell CARRIES, the total
    comes from ``len(cells)``, and they are therefore two independent readings of one population. A
    cell whose verdict is outside :data:`VERDICT_ORDER` lands in neither component and the totals
    part, which is exactly the shape #1012 describes — a state present in the data with no landing
    site in the enumeration. :func:`load_scorecard` refuses such a verdict on the way in, so this is a
    second fence behind the first, and it is the fence that survives the enumeration being edited.
    """
    n = count(cells)
    parts = [(v, n[v]) for v in VERDICT_ORDER]
    total = len(cells)
    rendered = sum(c for _, c in parts)
    if rendered != total:
        unplaced = sorted(set(n) - set(VERDICT_ORDER))
        raise ScorecardError(
            f"verdict breakdown does not reconcile: the states enumerated sum to {rendered} but "
            f"there are {total} cells. {len(unplaced)} verdict(s) have no landing site in "
            f"VERDICT_ORDER: {', '.join(unplaced) or '<none — the arithmetic itself is wrong>'}. "
            "Refusing to print a distribution that cannot be reconciled against its own total."
        )
    return parts, total


def check_completeness(cells: list[Cell], corpus: dict[str, int]) -> list[str]:
    """Every corpus id appears exactly once, and nothing outside the corpus appears at all.

    **This is the check whose absence cost ten cells.** An enumeration that closes to the right total
    can still be missing entries; only comparing against the corpus detects that.
    """
    problems: list[str] = []
    seen = Counter(c.id for c in cells)

    for dupe, n in sorted((i, n) for i, n in seen.items() if n > 1):
        problems.append(
            f"completeness: {dupe} appears {n} times — each requirement gets exactly one cell"
        )

    missing = sorted(set(corpus) - set(seen), key=_sort_key)
    if missing:
        problems.append(
            f"completeness: {len(missing)} requirement(s) in the ASVS corpus have NO cell — "
            f"the count cannot be correct while a cell is absent: {', '.join(missing)}"
        )

    unknown = sorted(set(seen) - set(corpus), key=_sort_key)
    if unknown:
        problems.append(
            f"completeness: {len(unknown)} cell(s) are not ASVS 5.0.0 requirement ids "
            f"(retired in 5.0, or a typo): {', '.join(unknown)}"
        )

    for c in cells:
        want = corpus.get(c.id)
        if want is not None and c.level != want:
            problems.append(f"{c.id}: level {c.level} but the corpus says L{want}")

    # A DECIDED verdict with no evidence at all is the conflation this whole tool exists to prevent:
    # a guess wearing a verdict's clothes. The method is explicit — every non-`unverified` cell carries
    # at least one anchor — but nothing enforced it, because `check_anchors` iterates the evidence a
    # cell HAS. A cell with none is not checked and fails nothing; the gate could only ever validate
    # evidence that existed, never assert that it must. Measured when this landed: 14 of 59 decided
    # cells carried zero anchors AND zero absence claims, several inherited from the prose lineage
    # where the verdict was reached but never anchored.
    unevidenced = sorted(
        (c.id for c in cells if c.verdict in DECIDED_VERDICTS and not c.evidence and not c.absence),
        key=_sort_key,
    )
    if unevidenced:
        problems.append(
            f"evidence: {len(unevidenced)} decided cell(s) carry NO anchor and NO absence claim, so "
            "nothing about them is verified — either anchor them or return them to `unverified`, "
            f"which is what an unevidenced verdict actually is: {', '.join(unevidenced)}"
        )
    return problems


def load_reviewer_exceptions(path: Path) -> dict[str, str]:
    """The record's named list of graded cells allowed to carry NO recorded reviewer (BACKLOG #1889).

    Each ``[[reviewer_exception]]`` entry names a cell ``id`` and its known ``provenance``: what git
    history says about who graded it. Read from the RECORD, never written into this module: the
    verifier is data-free (ADR 0156 section 7), and a list of cells with a gap is vaulted content.

    The rule is a Manager decision under the owner's /driver delegation, 2026-09-23, after an
    adversarial review. It is not an owner ruling.

    **The list may only shrink.** Remove an entry in the same change that lands the cell's honest
    re-score; :func:`check_reviewers` reports an entry the record no longer needs. **Never copy a
    provenance string into ``reviewed_by``.** It is what history shows, not a record of a review.

    A malformed entry fails closed, because it must not quietly waive a refusal. That covers a
    missing field, an id that is not a bare requirement id, a cell named twice, and a table placed
    after the first ``[[cell]]``. ``apply.py`` treats everything from a ``[[cell]]`` header to the
    next one as that cell's block, so it refuses to rewrite a record with a table sitting there
    rather than delete the table.
    """
    text = path.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    entries = data.get("reviewer_exception", [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ScorecardError(
            "reviewer_exception must be an array of tables, written `[[reviewer_exception]]`"
        )
    # EVERY entry must sit before the first cell, so the text before it is PARSED and must hold
    # all of them. The check compared the FIRST exception header with the first cell, by a
    # column-zero, unspaced search, so a second entry after a cell, or one whose header was
    # indented, spaced or quoted, loaded unrefused (BACKLOG #5460). Parsing the head reads every
    # spelling TOML admits. A cut that lands inside a string fails to parse and is refused, and a
    # cell the cut missed, written in a spelling the search does not know, shows up in the head.
    first_cell = re.search(r"^[ \t]*\[\[[ \t]*cell[ \t]*\]\]", text, re.M)
    if entries:
        head = text[: first_cell.start()] if first_cell else text
        try:
            before: dict[str, Any] | None = tomllib.loads(head)
        except tomllib.TOMLDecodeError:
            before = None
        if before is None or "cell" in before or before.get("reviewer_exception") != entries:
            # Fails closed on a layout it cannot confirm, too: a first cell header in a quoted
            # spelling, or a `[[cell]]` line inside a string above the exceptions. Both are valid
            # TOML and both are refused, so the message says how to write a record that loads.
            raise ScorecardError(
                "every [[reviewer_exception]] must come before the first [[cell]]: after it, "
                "apply.py reads the table as part of the cell above and refuses to rewrite the "
                "record. If they already do, write each cell header as a plain [[cell]] line "
                "and keep any [[cell]] text out of strings above them, so the order can be read"
            )
    out: dict[str, str] = {}
    for e in entries:
        cid = e.get("id")
        why = e.get("provenance")
        if not (isinstance(cid, str) and re.fullmatch(r"\d+(\.\d+)+", cid)):
            raise ScorecardError(
                f"reviewer_exception {e!r}: `id` must be a bare requirement id, like 1.2.3, with no "
                "V prefix and no spaces, or it can never match a cell"
            )
        if not (isinstance(why, str) and why.strip()):
            raise ScorecardError(
                f"reviewer_exception {cid!r}: needs a non-blank `provenance`. An entry that says "
                "nothing about who graded the cell is a waiver, not an exception"
            )
        if cid in out:
            raise ScorecardError(f"reviewer_exception {cid!r} is listed more than once")
        out[cid] = why
    return out


@dataclass(frozen=True)
class ReviewerAudit:
    """Who-graded-it coverage over the graded cells. Every id tuple is in the record's numeric order.

    ``absent``, ``blank`` and ``unnamed`` partition the graded cells with no recorded reviewer.
    ``unnamed`` is a structured table naming no reviewer (:attr:`Cell.names_no_reviewer`). Each of
    those is then in exactly one of ``by_decision``, ``by_exception`` or ``refused``.
    """

    graded: int
    absent: tuple[str, ...]
    blank: tuple[str, ...]
    unnamed: tuple[str, ...]
    by_decision: tuple[str, ...]
    by_exception: tuple[str, ...]
    refused: tuple[str, ...]
    #: Exception entries the record no longer needs, as ``(id, why)``.
    stale: tuple[tuple[str, str], ...]


def audit_reviewers(cells: list[Cell], exceptions: Mapping[str, str]) -> ReviewerAudit:
    """Classify every graded cell by whether the record says who graded it.

    Graded means a :data:`DECIDED_VERDICTS` verdict, the population the score counts;
    ``needs-review`` and ``unverified`` carry no verdict and are left out. A cell with no reviewer
    is covered when the owner CLOSED it and ``decision_closed_by`` names who settled it, or when it
    is in ``exceptions`` (see :func:`load_reviewer_exceptions`). Anything else is refused by
    :func:`check_reviewers`.
    """
    # Sorted once here, so every id list below comes out in the record's numeric order.
    graded = sorted(
        (c for c in cells if c.verdict in DECIDED_VERDICTS), key=lambda c: _sort_key(c.id)
    )
    absent: list[str] = []
    blank: list[str] = []
    unnamed: list[str] = []
    by_decision: list[str] = []
    by_exception: list[str] = []
    refused: list[str] = []
    for c in graded:
        if c.records_reviewer:
            continue
        state = c.reviewer_state
        (absent if state == "absent" else blank if state == "blank" else unnamed).append(c.id)
        # Closure AND a name: a decision_closed_by left behind on a reopened cell waives nothing.
        if c.decision_closed and c.decision_closed_by.strip():
            by_decision.append(c.id)
        elif c.id in exceptions:
            by_exception.append(c.id)
        else:
            refused.append(c.id)

    # The list may only shrink, so an entry that prevents no refusal is reported rather than kept.
    # "Has a reviewer" is the expected case: an honest re-score landed and the entry was not removed.
    by_id = {c.id: c for c in cells}
    stale: list[tuple[str, str]] = []
    for cid in sorted(set(exceptions) - set(by_exception), key=_sort_key):
        cell = by_id.get(cid)
        if cell is None:
            why = "no such cell in the record"
        elif cell.verdict not in DECIDED_VERDICTS:
            why = f"cell is {cell.verdict}, not graded"
        elif cell.records_reviewer:
            why = "cell now records a reviewer"
        else:
            why = "an owner closure already covers it"
        stale.append((cid, why))

    return ReviewerAudit(
        graded=len(graded),
        absent=tuple(absent),
        blank=tuple(blank),
        unnamed=tuple(unnamed),
        by_decision=tuple(by_decision),
        by_exception=tuple(by_exception),
        refused=tuple(refused),
        stale=tuple(stale),
    )


def check_reviewers(cells: list[Cell], findings: Findings, exceptions: Mapping[str, str]) -> None:
    """Refuse a graded cell that records no reviewer and is not covered (BACKLOG #1889).

    A refused cell is a PROBLEM, so verify exits 1. A stale exception entry is an ADVISORY: it is
    printed and counted, and it does not red the gate, because the change that makes an entry stale
    is an honest re-score, which must not fail for landing.
    """
    a = audit_reviewers(cells, exceptions)
    for cid in a.refused:
        if cid in a.absent:
            state = "absent"
        elif cid in a.blank:
            state = "blank"
        else:
            state = f"unnamed: reviewer is {UNRECORDED!r} and review_notes is empty"
        findings.problems.append(
            f"{cid}: graded cell records no reviewer (reviewed_by {state}), and neither "
            "an owner closure nor a [[reviewer_exception]] entry covers it. Record who graded it, "
            "from a real re-grade: unrecorded is not unreviewed, so never write a reconstructed "
            "value, and the exception list only shrinks (BACKLOG #1889)"
        )
    for cid, why in a.stale:
        findings.advise(
            "reviewer",
            f"{cid}: [[reviewer_exception]] entry is stale ({why}); remove it, the list only shrinks",
        )


#: Suffixes this module will submit to Python structural analysis. Everything else is ``foreign`` by
#: construction — no `ast` and no `tokenize` reaches a `.md`, `.ts`, `.yml` or `.toml` file, ever.
PYTHON_SUFFIXES: Final[frozenset[str]] = frozenset({".py", ".pyi"})


def _line_starts(text: str) -> list[int]:
    """The character offset each line of ``text`` starts at, for turning a token's (row, col) into one.

    Shared by :func:`_prose_spans` and :func:`_code_only`, which both map ``tokenize`` positions
    onto character offsets. ``tokenize`` columns are characters, not UTF-8 bytes, so this is exact.
    """
    return [0, *(m.end() for m in re.finditer("\n", text))]


def _prose_spans(text: str) -> list[tuple[int, int]] | None:
    """Character-offset spans of the docstrings and ``#`` comments in one Python source.

    ``None`` means the source could not be analysed — it does not parse, or does not tokenize. The
    caller must report that as UNDETERMINED rather than defaulting, because the default that feels
    natural is ``code`` and it would silently inflate the one number this split exists to deflate.

    **A docstring is identified STRUCTURALLY — the first statement of a module, class or function, via
    ``ast`` — and never by looking at the string's contents.** That is the whole design, and the
    alternative was measured and rejected: a token mask ("does this text look like code?") misfiles the
    Content-Security-Policy fragments in ``messagefoundry_webconsole/_security.py`` and the entire SQL
    Server and Postgres DDL as prose. Those are long, quoted, space-separated strings that read as
    English to a mask while being the literal subject of the control their cell cites. Position cannot
    make that mistake, and not because it is a better mask — because it never asks the question. A
    string that is not the first statement of a scope is not a docstring, whatever it reads like.

    Comments come from ``tokenize`` rather than a ``#`` scan, so a ``#`` inside a string literal is
    not mistaken for one — which the CSP and URL fragments in the live record depend on.
    """
    line_starts = _line_starts(text)

    def offset(row: int, col: int) -> int:
        return line_starts[row - 1] + col

    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    # Row pairs, not character columns: `ast` reports `col_offset` as a UTF-8 BYTE offset, which
    # disagrees with the character offsets everything else here uses the moment a line holds a
    # non-ASCII character. So `ast` is asked only WHICH string is a docstring, and `tokenize` — whose
    # columns are characters — supplies the span.
    doc_rows: set[tuple[int, int]] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
            and first.end_lineno is not None
        ):
            doc_rows.add((first.lineno, first.end_lineno))

    spans: list[tuple[int, int]] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT or (
                tok.type == tokenize.STRING and (tok.start[0], tok.end[0]) in doc_rows
            ):
                spans.append((offset(*tok.start), offset(*tok.end)))
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
        return None
    return spans


def _form_from_spans(
    path: str, spans: list[tuple[int, int]] | None, start: int
) -> AnchorForm | None:
    """Classify one landing site against pre-computed spans (see :func:`anchor_form`)."""
    if Path(path).suffix not in PYTHON_SUFFIXES:
        return "foreign"
    if spans is None:
        return None
    # The token's START decides, not any overlap. An `expect` that begins in code and runs into a
    # trailing lint-suppression comment is code; the OVERLAP rule calls it doc and reclassified 57 of
    # 1,712 live Python anchors that way when both were measured on 2026-08-09. (The suppression
    # directive is named in words, not written literally: ruff parses one in any comment, and this
    # module is also inside the corpus that absence patterns grep over.)
    return "doc" if any(lo <= start < hi for lo, hi in spans) else "code"


def anchor_form(path: str, text: str, start: int) -> AnchorForm | None:
    """The derived ``form`` of one anchor: where does its token actually land?

    ``path`` is the anchor's repo-relative path, ``text`` the file's contents as the anchor check read
    them, ``start`` the character offset of the match. ``None`` means undetermined — a Python file
    that would not parse — and is never silently folded into ``code``.

    This answers a question the record has been getting wrong by omission: **a quarter of its anchors
    resolve into prose or a non-Python file, and no structural or executable check reaches any of them,
    ever.** The record presented all of them as code evidence. Naming the form does not change a single
    verdict and must not: see :data:`AnchorForm` for the measurement and for why ``doc`` is a label
    rather than a demotion.
    """
    if Path(path).suffix not in PYTHON_SUFFIXES:
        return "foreign"
    return _form_from_spans(path, _prose_spans(text), start)


# --- sym + ctx: WHERE in the file's structure the token sits ---------------------------------------

#: The block-bearing fields of every statement that can nest another, and **the single source of truth
#: for both derivation and validation.** A `ctx` value is well-formed exactly when every element names
#: a key here and one of its fields, so a typo cannot produce a chain that silently never matches.
#: One table, two consumers — the alternative is a validator and a deriver that disagree, which is the
#: same defect shape as a gate whose check and whose error message were written separately.
_BLOCK_FIELDS: Final[dict[str, tuple[str, ...]]] = {
    "Try": ("body", "handlers", "orelse", "finalbody"),
    "TryStar": ("body", "handlers", "orelse", "finalbody"),
    "If": ("body", "orelse"),
    "For": ("body", "orelse"),
    "AsyncFor": ("body", "orelse"),
    "While": ("body", "orelse"),
    "With": ("body",),
    "AsyncWith": ("body",),
    "Match": ("cases",),
}

#: Nodes that nest a statement but are never reached by a name of their own: an ``ExceptHandler``
#: comes only via ``Try.handlers``, a ``match_case`` only via ``Match.cases``.
#:
#: **Kept separate from :data:`_TRANSPARENT` on purpose, and the separation was earned by a failed
#: injection.** "Can the walk descend into this?" and "does it contribute a chain element?" are two
#: questions, and a first cut answered both from one set. That made the second one UNTESTABLE:
#: deleting ``ExceptHandler`` from the transparent set silently stopped the walk DESCENDING rather
#: than starting to RECORD, the chain came out identical by a different route, and an injection that
#: should have reddened a test changed nothing observable. Two tables, two behaviours, both drivable.
_DESCEND_ONLY: Final[dict[str, tuple[str, ...]]] = {
    "ExceptHandler": ("body",),
    "match_case": ("body",),
}

#: Nodes descended through WITHOUT contributing an element — recording them would double every
#: handler chain (``Try.handlers>ExceptHandler.body``) for no added discrimination. Must name every
#: key of :data:`_DESCEND_ONLY`; a test asserts that, because the two are independent by design and
#: nothing else would notice them drifting apart.
_TRANSPARENT: Final[frozenset[str]] = frozenset({"ExceptHandler", "match_case"})

#: Nodes that OPEN A SYMBOL: they contribute a name to ``sym`` and RESET ``ctx``, because a block
#: chain is meaningful only within the symbol that contains it.
_SCOPE_NODES: Final = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

_SYM_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)*")


def _block_fields(node: ast.AST) -> tuple[str, ...]:
    """Which fields the walk may descend into. DESCENT ONLY — whether the step is recorded is
    :data:`_TRANSPARENT`'s question, asked separately in :func:`sym_ctx_at`."""
    if isinstance(node, (ast.Module, *_SCOPE_NODES)):
        return ("body",)
    name = type(node).__name__
    return _BLOCK_FIELDS.get(name) or _DESCEND_ONLY.get(name, ())


def _next_block(node: ast.AST, line: int) -> tuple[str, ast.AST] | None:
    """The (field, child) one level in that contains `line`, or ``None`` at the innermost node."""
    for fieldname in _block_fields(node):
        for child in getattr(node, fieldname, None) or []:
            lo = getattr(child, "lineno", None)
            hi = getattr(child, "end_lineno", None)
            if lo is not None and hi is not None and lo <= line <= hi:
                return fieldname, child
    return None


def derive_sym_ctx(text: str, line: int) -> tuple[str, str] | None:
    """The enclosing symbol and block chain at `line`. ``None`` when the source will not parse.

    ``sym`` is dotted and outermost-first (``SqlServerStore.route_handoff``), ``""`` at module level.
    ``ctx`` is the chain of block statements between the symbol and the line, joined by ``>``
    (``Try.body``, ``Try.body>If.orelse``), ``""`` when unnested.

    **``ctx``, NOT raw indentation, and the difference is the whole reason this field is shaped this
    way.** Cell 12.3.5 carries the identical 4-versus-8 indent mismatch as 10.5.4 and is a non-event —
    a hand-trimming slip, with ``ctx`` unchanged at both ends. Indentation flags it and would have to
    be triaged; ``ctx`` correctly does not fire, because nothing about the statement's position in the
    control flow changed. An indentation check would have spent a person's attention on a whitespace
    edit while claiming to be a structural signal.

    Containment is decided by LINE, so a one-line compound (``if x: y = 1``) attributes the line to the
    ``If`` rather than to the assignment inside it. `ast` reports ``col_offset`` as a UTF-8 BYTE offset,
    which disagrees with the character offsets the rest of this module uses the moment a line holds a
    non-ASCII character; line granularity has no such failure mode and every real anchor is a statement
    on its own line.

    **For a multi-line ``expect`` the line is the token's FIRST line**, matching what the drift
    advisory reports. Any backfill must derive at the same line or the 42 multi-line tokens in the
    record will mismatch by construction — not because anything moved, but because the two ends
    measured different lines.
    """
    tree = parse_or_none(text)
    return None if tree is None else sym_ctx_at(tree, line)


def parse_or_none(text: str) -> ast.Module | None:
    """``ast.parse`` that reports failure as a value. Callers must surface it, never default it."""
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError):
        return None


def sym_ctx_at(tree: ast.Module, line: int) -> tuple[str, str]:
    """The symbol/chain walk itself, split from parsing so a file is parsed once per run and not
    once per anchor — ``settings.py`` alone carries 218 anchors."""
    sym: list[str] = []
    ctx: list[str] = []
    node: ast.AST = tree
    while True:
        step = _next_block(node, line)
        if step is None:
            break
        fieldname, child = step
        name = type(node).__name__
        if not isinstance(node, (ast.Module, *_SCOPE_NODES)) and name not in _TRANSPARENT:
            ctx.append(f"{name}.{fieldname}")
        if isinstance(child, _SCOPE_NODES):
            sym.append(child.name)
            ctx.clear()  # a block chain is meaningful only INSIDE the symbol that holds it
        node = child
    return ".".join(sym), ">".join(ctx)


def malformed_sym_ctx(sym: str | None, ctx: str | None) -> str | None:
    """Why these values could never match anything, or ``None`` if they are well-formed.

    Well-formedness is checked against :data:`_BLOCK_FIELDS`, the same table the deriver walks, so a
    chain that is accepted here is one the deriver can actually produce. This is the only part of the
    sym/ctx feature that is FATAL rather than advisory, and the reason is that it is a defect in the
    RECORD rather than a fact about the code: no amount of engine movement can cause it, the fix is
    unambiguous, and an unmatchable chain otherwise sits there advising forever.
    """
    if sym is not None and sym and not _SYM_RE.fullmatch(sym):
        return f"sym {sym!r} is not a dotted Python identifier path"
    if ctx is None or not ctx:
        return None
    for element in ctx.split(">"):
        node, _, fieldname = element.partition(".")
        if node not in _BLOCK_FIELDS:
            return (
                f"ctx element {element!r} names {node!r}, which is not a block statement this "
                f"deriver can produce (known: {', '.join(sorted(_BLOCK_FIELDS))})"
            )
        if fieldname not in _BLOCK_FIELDS[node]:
            return (
                f"ctx element {element!r} names field {fieldname!r}, which {node} does not have "
                f"(known: {', '.join(_BLOCK_FIELDS[node])})"
            )
    return None


def check_anchors(cells: list[Cell], root: Path, findings: Findings) -> None:
    """Open every evidence anchor and assert its token still resolves, and resolves UNAMBIGUOUSLY.

    **Two outcomes, and they are not the same event.** A token that is GONE or AMBIGUOUS reds the gate:
    the claim it supported may now be false, or cannot be checked. A token that is unique and present
    but sits at a different line is an ADVISORY: the evidence is exactly where searching for it says it
    is, and only the recorded number is stale. Conflating the two is what made this gate red every
    morning for a reason nobody had to act on — and a gate in that state is one whose next real finding
    gets waved through. There was one underneath: a cell asserting a control was absent that had since
    been built.

    **Uniqueness is not pedantry; it is the whole locator.** An ``expect`` that occurs many times in its
    file resolves from almost anywhere: with ``await conn.rollback()`` appearing 101 times in one
    module, any line in that file sits near some occurrence, so the anchor cannot fail and certifies
    nothing. Two such anchors sat in this scorecard as evidence for weeks. Because uniqueness now does
    the locating alone, it is the strictest rule here.

    It also closes a defect in the REPAIR path rather than the detection path. A re-anchor to the
    nearest occurrence can silently install a *stale-but-resolving* anchor that passes forever. That
    happened live: after ADR 0154 landed, ``UPDATE sessions SET revoked_at=`` had two occurrences 19
    lines apart — one the keep-N revoke, one a different method entirely — and a positional check would
    have accepted the wrong one. A repair is exactly where suspicion lapses, because the tool has just
    proved it works. Rejecting the ambiguity outright is what makes the repair safe.

    **What this still cannot see, stated so nobody reads more into a green than is there.** ``expect``
    is matched as a substring of the file, so a statement that moves into a ``try``, into a different
    function, or under a different condition still resolves. The anchor certifies *this token exists in
    this file, once* — not *this control operates on the path the cell describes*. A cell can therefore
    be green here and wrong: measured 2026-08-09 on 15.3.1, which was ``pass`` with every anchor
    resolving while the control it named had a hole, found only by executing the code.

    Each anchor that LOCATES is also given a derived :data:`AnchorForm` (:func:`anchor_form`) and
    counted into ``findings.anchor_forms``. That is reporting only — no branch here reads it, and no
    verdict depends on it.
    """
    # Per-run caches. 1,980 live anchors concentrate onto ~224 distinct files (`settings.py` alone
    # carries 218), so both the read and the parse are re-done an order of magnitude more often than
    # there are files to do them on.
    text_cache: dict[Path, str] = {}
    spans_cache: dict[Path, list[tuple[int, int]] | None] = {}
    ast_cache: dict[Path, ast.Module | None] = {}
    resolved_root = root.resolve()
    # Keyed on the authored path, not the joined target: on Windows `C:y` and `y` join to one target
    # but only one of them passes `_is_within_tree`.
    inside_cache: dict[str, bool] = {}
    for c in cells:
        for a in c.evidence:
            target = root / a.path
            # Resolved, so a symlink out of the tree is caught as well as a `..` or absolute path.
            # The loader refuses the last two; a Cell built in code does not pass through it, and
            # an anchor read outside the root certifies a tree nobody asked about (BACKLOG #5459).
            # Cached, keyed as said above: the anchors concentrate onto few files.
            if a.path not in inside_cache:
                inside_cache[a.path] = _is_within_tree(a.path) and target.resolve().is_relative_to(
                    resolved_root
                )
            if not inside_cache[a.path]:
                findings.problems.append(
                    f"{c.id}: evidence path {a.path} resolves outside the root {root}, so it is "
                    "not evidence about the engine tree being checked"
                )
                continue
            if not target.is_file():
                findings.problems.append(f"{c.id}: evidence path {a.path} does not exist")
                continue
            if target not in text_cache:
                text_cache[target] = target.read_text(encoding="utf-8", errors="replace")
            text = text_cache[target]
            findings.checked_anchors += 1
            # The locator itself is :func:`locate_anchor`, shared with every other tool that asks the
            # same question. What stays here is the POLICY -- which outcome is fatal, which is
            # advisory, and what the operator is told -- because that differs per caller and merging
            # it into the locator is what would make a reporter accidentally into a gate.
            found = locate_anchor(text, a.expect)
            if found.status == ANCHOR_AMBIGUOUS:
                findings.problems.append(
                    f"{c.id}: {a.path}:{a.line} anchor is AMBIGUOUS — {a.expect!r} occurs "
                    f"{found.occurrences} times in the file, so the line number is not load-bearing "
                    "and a re-anchor cannot be checked. Cite a longer token that appears exactly once"
                )
                continue
            if found.status == ANCHOR_GONE:
                # DELIBERATE NON-AFFORDANCE: this branch does NOT propose a replacement anchor, and
                # must not be "improved" to fuzzy-match a nearby similar line and suggest one. That
                # single affordance is what manufactures silent corruption, because a GONE token has
                # FOUR possible causes and only two of them are re-anchors:
                #
                #   (a) moved beyond detection, control intact   -> re-anchor          (mechanical)
                #   (b) renamed or refactored, control intact    -> re-anchor          (judgment)
                #   (c) THE GAP THIS ANCHOR CERTIFIED WAS CLOSED -> RETIRE the anchor, rewrite the
                #       residual; the verdict may IMPROVE
                #   (d) the control was removed or weakened      -> the claim is broken; RE-SCORE
                #
                # Worked example of (c), measured 2026-08-09: cell 3.7.5 anchored
                # `pyproject.toml:311 testpaths = ["tests"]`. BACKLOG #1027 widened testpaths to
                # include the web console package, so the token vanished -- but the anchor existed to
                # certify an EXCLUSION (the bucket-drift guard does not run), and that exclusion had
                # just been CLOSED, because the guard's test sits inside the path #1027 added. A
                # re-anchor to the new line would have pointed the anchor at the code that closed the
                # gap while the residual still narrated the gap: a stale-but-resolving anchor,
                # green forever, asserting the opposite of the truth. It was retired instead.
                #
                # A human distinguishes (a)-(d) by reading the cell. A tool cannot, so this one says
                # what it found and stops. Reporting candidate locations would be acceptable;
                # recommending one is not.
                findings.problems.append(
                    f"{c.id}: {a.path}:{a.line} no longer contains {a.expect!r} anywhere in the file "
                    "— the evidence is GONE. Re-read the cell before touching the anchor: the token "
                    "may have moved, been renamed, had the gap it certified CLOSED (retire it), or "
                    "had its control removed (re-score). Do not re-anchor by default"
                )
                continue
            # Unique, and therefore LOCATED: past the guards above, the token occurs exactly once in
            # this file, so its presence alone pins the evidence and the line number proves nothing
            # extra. Report any disagreement with the record.
            #
            # `start` and `line` are non-None for exactly this status. Narrowed with a branch rather
            # than an `assert`, which `python -O` strips: this is the only place the invariant is
            # relied on, so losing it silently under an optimised interpreter would be free.
            if found.start is None or found.line is None:
                raise ScorecardError(
                    f"{c.id}: the anchor locator reported LOCATED for {a.path} without a position"
                )
            start, actual = found.start, found.line
            # Derived form of the landing site. Only anchors that reached here are classified: a GONE
            # or AMBIGUOUS token has no single landing site, so inventing a form for it would be a
            # made-up number in a split whose whole purpose is to stop the record overstating itself.
            if target not in spans_cache:
                spans_cache[target] = (
                    _prose_spans(text) if Path(a.path).suffix in PYTHON_SUFFIXES else None
                )
            findings.anchor_forms[
                _form_from_spans(a.path, spans_cache[target], start) or "undetermined"
            ] += 1
            if actual != a.line:
                # The ONLY producer the summary's "carry a stale line number" sentence describes.
                findings.advise(
                    "line",
                    f"{c.id}: {a.path} — {a.expect!r} is unique and present, recorded at line "
                    f"{a.line} but actually at {actual} (offset {actual - a.line:+d}). "
                    "Advisory: the line is a navigation aid, not the proof",
                )
            _check_sym_ctx(c.id, a, text, actual, ast_cache, target, findings)


def _check_sym_ctx(
    cell_id: str,
    a: Anchor,
    text: str,
    actual: int,
    ast_cache: dict[Path, ast.Module | None],
    target: Path,
    findings: Findings,
) -> None:
    """Validate a recorded ``sym``/``ctx`` against where the token now sits.

    **THIS IS A DISPLACEMENT SIGNAL, NOT A DEFECT DETECTOR; its security-relevant precision measured
    0 of 1 on the only datum the corpus offers, because 10.5.4's red was a HARDENING.** The change
    that moved that statement into a ``try`` made the code safer, and a structural check fired on it.
    Read this field as "your reasoning about this cell is stale, go re-read it" — never as "something
    is wrong here". A signal described as a defect detector, in the place people read it, will be
    quoted as one, and this one would then be quoted at 0% precision.

    That is why a mismatch is an ADVISORY and not a problem. The only fatal outcome is a value that is
    malformed (:func:`malformed_sym_ctx`) — a defect in the record, which no engine movement can cause.

    **ADDITIVE to the line-drift advisory, never a replacement.** The two catch different things and
    neither dominates: a token can move hundreds of lines without leaving its symbol (drift fires,
    sym/ctx does not), and a token can be welded into a new ``try`` or ``if`` without moving at all
    (sym/ctx fires, drift does not).

    Measured 2026-08-09, vault ``origin/main`` 1a59e4a1's anchors against engine tree ``4667e945``,
    over the 1,712 Python anchors that locate and parse. **The region is the innermost node the
    ``(sym, ctx)`` PAIR pins** — both fields must match, so the pair is only as loose as its tighter
    half:

    - **536 of 1,712 (31.3%)** sit in a region spanning MORE than the 81 lines the retired +/-40
      window covered. For those, sym/ctx alone is the LOOSER of the two signals.
    - Region spans: median 33, p90 567, max 9,799.
    - 1,403 of 1,712 are unnested (``ctx == ""``) and 280 are at module level (``sym == ""``), so for
      most anchors the pair reduces to "which function is this in".

    **The 38.4% / 639 figure this work was briefed with is reproducible, under a LOOSER definition:**
    scoring the region as the enclosing SYMBOL only, ignoring the ``ctx`` refinement, gives **634** at
    this ref against that brief's 639. Both definitions support the same conclusion and it is the only
    one that matters here — replacing drift with sym/ctx would lose detection on roughly a third of
    the record — so this stays additive either way.
    """
    if a.sym is None and a.ctx is None:
        return  # not asserted. Absence of the field is not an assertion that the region is empty.
    findings.checked_sym_ctx += 1
    problem = malformed_sym_ctx(a.sym, a.ctx)
    if problem:
        findings.problems.append(
            f"{cell_id}: {a.path}:{a.line} {problem}. A chain this deriver cannot produce would "
            "advise forever without ever matching, so it is refused rather than left to rot"
        )
        return
    if Path(a.path).suffix not in PYTHON_SUFFIXES:
        findings.problems.append(
            f"{cell_id}: {a.path}:{a.line} records sym/ctx on a non-Python file, which has no "
            "enclosing symbol and no block structure — no derivation can ever confirm or deny it"
        )
        return
    if target not in ast_cache:
        ast_cache[target] = parse_or_none(text)
    tree = ast_cache[target]
    if tree is None:
        findings.advise(
            "unparseable",
            f"{cell_id}: {a.path} — sym/ctx recorded but the file will not parse, so neither could "
            "be derived. Advisory: UNDETERMINED, which is not the same as agreeing",
        )
        return
    got_sym, got_ctx = sym_ctx_at(tree, actual)
    if a.sym is not None and a.sym != got_sym:
        findings.advise(
            "sym",
            f"{cell_id}: {a.path} — {a.expect!r} recorded sym={a.sym!r} but now sits in "
            f"sym={got_sym!r} (line {actual}). Advisory: DISPLACEMENT, not a defect — re-read the "
            "cell's reasoning, do not assume anything is wrong",
        )
    if a.ctx is not None and a.ctx != got_ctx:
        findings.advise(
            "ctx",
            f"{cell_id}: {a.path} — {a.expect!r} recorded ctx={a.ctx!r} but now sits in "
            f"ctx={got_ctx!r} (line {actual}). Advisory: DISPLACEMENT, not a defect — the control "
            "flow around this token changed, which may be a HARDENING (10.5.4 was)",
        )


def check_absences(cells: list[Cell], root: Path, findings: Findings) -> None:
    """An absence is proven only when its pattern is quiet AND its positive control still speaks.

    The control reads RAW text over every root. The pattern reads raw text under the shipped roots,
    ``harness/`` included, and a code-only view under ``scripts/`` (see :data:`_CODE_ONLY_ROOTS`).
    The in-scope operator PowerShell reads with its comments blanked, and the IDE's TypeScript and
    the web console's JavaScript read raw (see :func:`_absence_sources`).

    **INERT and BLIND are both asked of the view as well as of the raw text (BACKLOG #2210).** The
    raw questions alone let two things through silently. A mutation the view blanks cannot fire
    under a code-only root, though the raw check says the pattern fires on it. And a control
    sighted only in code-only text the view blanks proves nothing about what the pattern could
    see. When the claim's own ``mutation_path`` is a file the corpus read through the view, that
    view is the only text the pattern reads there, so each is a FAIL, printed in the INERT and
    BLIND shapes, and there the control must be sighted in the view of a code-only file.
    Otherwise the claim covers the shipped roots too, which read raw, so each is NAMED as an
    advisory (``view-inert``, ``view-blind``) and never silent. A mutation whose tokenizing stops
    early is blanked as far as it got: a match that ends there settles it, and otherwise it is
    named ``view-undetermined`` rather than cleared. A stop with nothing but whitespace after it,
    such as a fragment's unclosed bracket, left no text unblanked, so that view is judged whole
    (BACKLOG #2275). A view FAIL does not skip the FALSE check, because the pattern is well-formed
    and its hits still mean something.

    A ``mutation_path`` naming a file the corpus would never read, such as PowerShell outside the
    operator directory, asks no view question and is named ``unread-path``: a reintroduction there is
    invisible to the FALSE check, and nothing else would say so. Each message names the view the
    claim was judged against, code-only for Python and comment-blanking for operator PowerShell.
    """
    raw_texts, pattern_texts, viewed = _absence_corpus(root)
    viewed_paths = {p for p in viewed if p is not None}
    # Split by view kind, so a control sighted in one kind of view never stands in for another.
    # A PowerShell view keeps strings that the Python view blanks.
    python_views: list[str] = []
    powershell_views: list[str] = []
    for text, seen_as in zip(pattern_texts, viewed, strict=True):
        if seen_as is not None:
            kind = powershell_views if _is_powershell(PurePosixPath(seen_as)) else python_views
            kind.append(text)
    for c in cells:
        for a in c.absence:
            findings.checked_absences += 1
            # Before asking what the corpus says, ask whether the pattern is a pattern at all. A prose
            # narration greps to nothing and is indistinguishable from a true absence.
            raw_inert = not re.search(a.pattern, a.mutation)
            mutation_rel = PurePosixPath(a.mutation_path.replace("\\", "/"))
            # An in-scope operator script is read only through its view, so a claim naming one
            # lands there even before the file exists.
            # Every PowerShell file the corpus views is operator PowerShell, and each one lands.
            ps_landing = _is_operator_powershell(mutation_rel)
            lands_in_view = ps_landing or mutation_rel.as_posix() in viewed_paths
            # A file the corpus never reads gets no view: no view question about it can be answered,
            # and the FALSE check below never sees that file, so the gap is named rather than silent.
            # mutation_path names a file. An existing directory is not judged here, and a `..`
            # segment is unread whatever it lexically starts with.
            unread = bool(mutation_rel.parts) and not (root / mutation_rel).is_dir()
            unread = unread and (".." in mutation_rel.parts or not _corpus_reads(mutation_rel))
            if unread and not raw_inert:
                findings.advise(
                    "unread-path",
                    f"{c.id}: absence claim's reintroduction lands in {a.mutation_path!r}, a file "
                    f"the absence corpus never reads, so {a.pattern!r} would stay quiet on a "
                    "reintroduction there. The claim is judged only against the files the corpus "
                    "reads",
                )
            view_inert = False
            # The view is chosen by the claim's path, by the corpus's own rule, whether or not that
            # file exists yet. A Python file the corpus reads, or no path at all, is asked of the
            # Python view, since such a claim covers every root. A TypeScript or JavaScript path is
            # read raw, and an unread path has no view, so neither asks a view question. So the two
            # advisories below only ever name the Python view: a PowerShell path either lands in
            # its view or is unread.
            asks_view = not unread and not mutation_rel.name.endswith(_SCRIPT_SUFFIXES)
            view, files = (
                ("comment-blanking", _POWERSHELL_LABEL)
                if ps_landing
                else ("code-only", _CODE_ONLY_LABEL)
            )
            if not raw_inert and asks_view:
                mutation_view, cut = _pattern_view(mutation_rel, a.mutation) or _code_only_view(
                    a.mutation
                )
                if cut is not None and not a.mutation[cut:].strip():
                    # Every token was read before the stop, so the view is whole and the claim is
                    # decided, not UNDETERMINED (BACKLOG #2275).
                    cut = None
                reach = len(a.mutation) if cut is None else cut
                if not any(m.end() <= reach for m in re.finditer(a.pattern, mutation_view)):
                    if cut is not None:
                        findings.advise(
                            "view-undetermined",
                            f"{c.id}: absence claim's reintroduction {a.mutation!r} stops "
                            f"tokenizing before {a.pattern!r} matches in it, so whether the "
                            f"{_CODE_ONLY_LABEL} code-only view hides it is UNDETERMINED, not "
                            "cleared",
                        )
                    elif lands_in_view:
                        view_inert = True
                    else:
                        findings.advise(
                            "view-inert",
                            f"{c.id}: absence claim is INERT under the {_CODE_ONLY_LABEL} code-only "
                            f"view — {a.pattern!r} does not match its reintroduction "
                            f"{a.mutation!r} once the view blanks it, so a reintroduction in a "
                            f"{_CODE_ONLY_LABEL} file the view reads would stay quiet. The shipped "
                            "roots read raw and still see it",
                        )
            if raw_inert or view_inert:
                # One site for both, so every INERT line has the one shape a parser reads.
                where = (
                    ""
                    if raw_inert
                    else f" once the {view} view {a.mutation_path!r} is read through blanks it"
                )
                findings.problems.append(
                    f"{c.id}: absence claim is INERT — {a.pattern!r} does not match its own stated "
                    f"reintroduction {a.mutation!r}{where}, so it would stay quiet if the thing "
                    "came back"
                )
                if raw_inert:
                    continue
            control_rx = re.compile(a.positive_control)
            seen_raw = any(control_rx.search(t) for t in raw_texts)
            if lands_in_view:
                same_kind = powershell_views if ps_landing else python_views
                seen_view = any(control_rx.search(t) for t in same_kind)
            else:
                seen_view = seen_raw and any(control_rx.search(t) for t in pattern_texts)
            if not seen_raw or (lands_in_view and not seen_view):
                # One site for both, for the same reason as INERT above.
                # Keep "that tokenizes" word for word: the vault's baseline parser matches it. An
                # operator PowerShell view always completes, so it counts as a file that tokenizes.
                where = (
                    ""
                    if not seen_raw
                    else f", searched in the {view} view of every {files} file that tokenizes,"
                )
                findings.problems.append(
                    f"{c.id}: absence claim is BLIND — its positive control "
                    f"{a.positive_control!r}{where} matches nothing, so a zero result for "
                    f"{a.pattern!r} proves nothing"
                )
                if not seen_raw:
                    continue
            elif not seen_view:
                # Raw, the control speaks, and the control corpus is never narrowed. But every
                # sighting is text the pattern cannot read, so it must not pass as proof silently.
                # Every raw sighting is in a viewed file, so name the views that hid it.
                hid_in_powershell = {
                    _is_powershell(PurePosixPath(seen_as))
                    for raw_text, seen_as in zip(raw_texts, viewed, strict=True)
                    if seen_as is not None and control_rx.search(raw_text)
                }
                hidden = " or in ".join(
                    (
                        f"{_POWERSHELL_LABEL} comments, which the comment-blanking view hides"
                        if is_ps
                        else f"{_CODE_ONLY_LABEL} comments or string contents, which the code-only "
                        "view hides"
                    )
                    for is_ps in sorted(hid_in_powershell)
                )
                findings.advise(
                    "view-blind",
                    f"{c.id}: absence claim's positive control {a.positive_control!r} is sighted "
                    f"only in {hidden} from {a.pattern!r}, so the sighting proves nothing about "
                    "that search",
                )
            hits = _grep_count(a.pattern, pattern_texts)
            if hits:
                findings.problems.append(
                    f"{c.id}: absence claim is FALSE — {a.pattern!r} now matches {hits} time(s); "
                    f"the thing recorded as missing exists"
                )


def _absence_sources(root: Path) -> list[Path]:
    """Every file the absence corpus reads, in the order :func:`_absence_corpus` reads them.

    Python under the shipped roots and ``scripts/``; the operator-run PowerShell owner ruling R3
    (2026-10-02) puts in the assessed scope (:func:`_operator_powershell_sources`); and the IDE
    extension's TypeScript and the web console's JavaScript (:func:`_script_sources`). Before
    BACKLOG #2040's widening the corpus read ``*.py`` only, so an absence claim never saw an
    in-scope file in any other language.
    """
    return _python_sources(root) + _operator_powershell_sources(root) + _script_sources(root)


#: The roots whose ``*.py`` the corpus reads. messagefoundry_toolkit receives code that moves out of
#: messagefoundry/ (ADR 0201), so an absence claim must keep reading it there.
_PYTHON_ROOTS: Final[tuple[str, ...]] = (
    "messagefoundry",
    "messagefoundry_webconsole",
    "messagefoundry_toolkit",
    "harness",
    "scripts",
)
_PYTHON_SKIP_DIRS: Final[frozenset[str]] = frozenset({".venv", "__pycache__"})


def _is_python_source(rel: PurePosixPath) -> bool:
    """Whether the corpus reads a Python file at ``rel``, whether or not it exists."""
    return (
        rel.suffix.lower() == ".py"
        and bool(rel.parts)
        and rel.parts[0] in _PYTHON_ROOTS
        and _PYTHON_SKIP_DIRS.isdisjoint(rel.parts)
    )


def _python_sources(root: Path) -> list[Path]:
    out: list[Path] = []
    for pkg in _PYTHON_ROOTS:
        base = root / pkg
        if base.is_dir():
            # Case-insensitive on every platform, as the rule is, so the two agree on Linux too.
            out.extend(
                p
                for p in base.rglob("*.py", case_sensitive=False)
                if _is_python_source(_rel(root, p))
            )
    return out


def _rel(root: Path, p: Path) -> PurePosixPath:
    return PurePosixPath(p.relative_to(root).as_posix())


#: The directory of operator-run PowerShell. Owner ruling R3 (2026-10-02) puts the operator-run
#: scripts in the assessed scope: ``scripts/service/`` and any script the operator documentation
#: tells a deployer to run. Owner ruling R1 (2026-10-05) puts ``measure-store-access.ps1`` in it,
#: replacing a reading of R3 that left it out, so every script in the directory is read. ``docs/ASVS-ASSESSMENT-METHOD.md`` section 2
#: states that scope. Every other ``.ps1`` under ``scripts/`` is coordination, worktree, hook or
#: development tooling, which R3 puts out, so it is not read. That is a reading of today's tree and
#: nothing enforces it: an operator-run ``.ps1`` added outside this directory is unread until it is
#: named here. A claim whose ``mutation_path`` names one is named ``unread-path``, not judged silently.
_OPERATOR_POWERSHELL_DIR: Final[str] = "scripts/service"

#: The operator PowerShell, as a reader sees it named in a finding.
_POWERSHELL_LABEL: Final[str] = f"{_OPERATOR_POWERSHELL_DIR}/ PowerShell"

#: Matched case-insensitively, as the crypto gate's PowerShell arm matches them.
_POWERSHELL_SUFFIXES: Final[tuple[str, ...]] = (".ps1", ".psm1")


def _is_operator_powershell(rel: PurePosixPath) -> bool:
    """Whether ``rel`` names in-scope operator PowerShell, whether or not the file exists."""
    return _is_powershell(rel) and rel.is_relative_to(_OPERATOR_POWERSHELL_DIR)


def _operator_powershell_sources(root: Path) -> list[Path]:
    """The in-scope operator-run PowerShell, read through :func:`_powershell_code_only`."""
    base = root / _OPERATOR_POWERSHELL_DIR
    if not base.is_dir():
        return []
    return sorted(
        p for p in base.rglob("*") if p.is_file() and _is_operator_powershell(_rel(root, p))
    )


#: The TypeScript and JavaScript roots, suffixes and pruned directories. A COPY of
#: ``NON_PYTHON_WALK_ROOTS``, ``NON_PYTHON_SUFFIXES`` and ``NON_PYTHON_SKIP_DIRS`` in
#: ``scripts/security/crypto_inventory_check.py``, not an import: the vault runs this file as a bare
#: script with only ``scripts/asvs`` on ``sys.path`` (tests/test_asvs_verifier_vault_contract.py), so
#: a first-party import would break it there. tests/test_asvs_scorecard.py pins the copy to the gate.
_SCRIPT_ROOTS: Final[tuple[str, ...]] = ("ide", "messagefoundry_webconsole")
_SCRIPT_SUFFIXES: Final[tuple[str, ...]] = (".ts", ".js", ".mjs", ".cjs")
_SCRIPT_SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {"node_modules", "out", "dist", ".vscode-test", "coverage"}
)

#: The one difference from the crypto gate's walk: the extension's own test suite. It does not
#: ship, and the Python corpus never reads ``tests/`` either. Read raw, a test's fixture data
#: matches patterns written for shipped code, such as a handler named by a two-character string.
_SCRIPT_TEST_DIRS: Final[frozenset[str]] = frozenset({"ide/src/test"})
#: ``ide/esbuild.js`` is read on purpose, though ``ide/.vscodeignore`` leaves it out of the
#: package. Its settings (a banner, a define, an inject) become text in the shipped
#: ``dist/extension.js``, and ``dist/`` is pruned above, so it is the only place that text is read.
#: A hit there can over-report; skipping it would go quiet on shipped code.


def _is_script_source(rel: PurePosixPath) -> bool:
    """Whether the corpus reads a TypeScript or JavaScript file at ``rel``, existing or not."""
    parts = rel.parts
    return (
        rel.name.endswith(_SCRIPT_SUFFIXES)
        and len(parts) > 1
        and parts[0] in _SCRIPT_ROOTS
        and _SCRIPT_SKIP_DIRS.isdisjoint(parts[1:-1])
        and not any(rel.is_relative_to(d) for d in _SCRIPT_TEST_DIRS)
    )


def _script_sources(root: Path) -> list[Path]:
    """Every first-party TypeScript or JavaScript source under :data:`_SCRIPT_ROOTS`.

    **Known limit: these files are read RAW.** No lexer here tells a ``//`` comment from the ``//``
    of a URL in a string, so comments and string contents stay visible to the pattern. A claim can
    therefore read FALSE on a token a comment or a string names, which over-reports; it never goes
    quiet on a real call.
    """
    out: list[Path] = []
    for name in _SCRIPT_ROOTS:
        base = root / name
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in base.walk():
            dirnames[:] = [
                d
                for d in dirnames
                if d not in _SCRIPT_SKIP_DIRS
                and (dirpath / d).relative_to(root).as_posix() not in _SCRIPT_TEST_DIRS
            ]
            # Pruning above only saves the walk; the predicate decides.
            out.extend(dirpath / f for f in filenames if _is_script_source(_rel(root, dirpath / f)))
    return sorted(out)


def _powershell_code_only(text: str) -> str:
    """``text`` with PowerShell comment lines replaced by spaces, IN PLACE.

    The same decisions as ``_powershell_code`` in ``scripts/security/crypto_inventory_check.py``,
    which tests/test_asvs_scorecard.py pins: a line whose code starts with ``#`` is a comment, and a
    ``<#`` opens a block comment only where it starts the remaining code on a line. That function
    drops what it removes; this one blanks it, so line structure holds as in :func:`_code_only`.

    Strings are NOT blanked, unlike the Python view, because these are shipped operator scripts and
    a pattern that names a string argument must still fire on them.

    Known limits. One over-reports: a trailing ``#`` comment after code is kept, as the gate keeps
    it. At least three under-report, because the rule reads lines, not tokens: a ``#Requires``
    directive is blanked as a comment; a here-string line that starts with ``#`` is blanked; and a
    here-string line that starts with ``<#`` opens a block that hides every line up to the next
    ``#>``. The gate names that last one as its own residual.
    """
    out: list[str] = []
    in_block = False
    for raw_line in text.splitlines(keepends=True):
        content = raw_line.splitlines()[0]
        ending = raw_line[len(content) :]
        line = content
        if in_block:
            end = line.find("#>")
            if end < 0:
                out.append(" " * len(content) + ending)
                continue
            line = line[end + 2 :]
            in_block = False
        while True:
            stripped = line.lstrip()
            if not stripped.startswith("<#"):
                break
            end = stripped.find("#>", 2)
            if end < 0:
                in_block = True
                line = ""
                break
            line = stripped[end + 2 :]
        stripped = line.strip()
        kept = line if stripped and not stripped.startswith("#") else ""
        # What survives is always a suffix of the line, so blanking the rest keeps every column.
        out.append(" " * (len(content) - len(kept)) + kept + ending)
    return "".join(out)


def _is_powershell(rel: PurePosixPath) -> bool:
    return rel.suffix.lower() in _POWERSHELL_SUFFIXES


def _corpus_reads(rel: PurePosixPath) -> bool:
    """Whether :func:`_absence_sources` would read a file at ``rel``, whether or not it exists.

    The three predicates each walk filters its files through, so the answer and the walk share one
    rule set.
    """
    return _is_python_source(rel) or _is_operator_powershell(rel) or _is_script_source(rel)


def _pattern_view(rel: PurePosixPath, text: str) -> tuple[str, int | None] | None:
    """The view the absence pattern reads ``text`` through at ``rel``, or ``None`` for raw.

    One rule, used for a corpus file and for a claim's mutation landing in one. The result has
    :func:`_code_only_view`'s shape: a PowerShell view never stops early, and a Python view may.
    """
    if _is_powershell(rel):
        return _powershell_code_only(text), None
    if _is_python_source(rel) and rel.parts[0] in _CODE_ONLY_ROOTS:
        return _code_only_view(text)
    return None


#: Roots whose files the absence PATTERN reads through :func:`_code_only` (BACKLOG #2040). Tooling
#: here names the tokens it hunts for -- a crypto detector table maps the KDF call names to ``kdf``,
#: a CI comment names GitHub's query API -- and a raw grep read those names as the thing itself, so
#: claims about shipped code read FALSE on hits in a tool. Owner ruling R3 (2026-10-02) settled the
#: scope: only the operator-run scripts are in it. Every ``.py`` under ``scripts/`` stays in the
#: corpus anyway, and narrowing it is a separate decision. For the PATTERN that reading over-reports
#: a hit, the safe direction. It is NOT safe for the positive control, which reads the same files
#: raw: a control sighted only in out-of-scope tooling clears BLIND for an in-scope claim. The
#: same holds for the TypeScript, JavaScript and PowerShell this corpus also reads raw for the
#: controls (:func:`_absence_sources`). The in-scope PowerShell
#: is read through :func:`_powershell_code_only` instead. A real call in a script still reads FALSE
#: when the pattern names code. A
#: pattern that names a string ARGUMENT cannot fire here, and that is this view's cost: for a claim
#: whose own mutation goes quiet under it, the view does narrow the scope. :func:`check_absences`
#: names each such claim as a ``view-inert`` advisory, so the count is whatever a run prints beside
#: its ref pair, never a number typed in here. The positive control never uses this view, so no
#: control can go quiet because of it; a control sighted ONLY in text the view hides is named
#: ``view-blind`` instead.
#:
#: ``harness/`` is deliberately NOT here. It ships (the ``messagefoundry-harness`` package on PyPI),
#: and a string-argument claim -- a cookie's SameSite value, an HTTP method name in quotes -- must
#: still fire there. Never QUOTE such a token in this file: a copy of it read raw matches the claim.
_CODE_ONLY_ROOTS: Final[frozenset[str]] = frozenset({"scripts"})

#: The same roots, as a reader sees them named in a finding.
_CODE_ONLY_LABEL: Final[str] = ", ".join(f"{r}/" for r in sorted(_CODE_ONLY_ROOTS))

#: The literal parts of an f- or t-string, which :func:`_code_only` blanks like a comment. The
#: code inside the braces arrives as ordinary tokens and stays visible, so ``f"{hashlib.md5(x)}"``
#: still fires.
_LITERAL_MIDDLES: Final[frozenset[int]] = frozenset(
    {tokenize.FSTRING_MIDDLE, tokenize.TSTRING_MIDDLE}
)


def _absence_corpus(root: Path) -> tuple[list[str], list[str], list[str | None]]:
    """Read the corpus once: raw texts for the positive controls, and the texts patterns search.

    The third list names, as a POSIX path relative to ``root``, each file whose pattern text is a
    view, and holds ``None`` for one read raw. A ``.py`` file under a code-only root is read through
    the code-only view, and one that will not tokenize is read raw, so it is ``None`` too. An
    in-scope PowerShell file is read through :func:`_powershell_code_only`, which always completes.
    TypeScript and JavaScript are read raw. :func:`check_absences` asks this list whether a claim's
    ``mutation_path`` is read through a view, so the answer is the corpus's own and never a second
    copy of its rules.
    """
    raw: list[str] = []
    view: list[str] = []
    viewed: list[str | None] = []
    for path in _absence_sources(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        raw.append(text)
        rel = _rel(root, path)
        pattern_text, seen_as = text, None
        got = _pattern_view(rel, text)
        if got is not None and got[1] is None:
            pattern_text, seen_as = got[0], rel.as_posix()
        view.append(pattern_text)
        viewed.append(seen_as)
    return raw, view, viewed


def _code_only(text: str) -> str:
    """``text`` with comments and string-literal contents replaced by spaces, IN PLACE.

    Every blanked character becomes a space and every newline survives, so line and column
    structure hold and the code between the blanks is byte-for-byte what it was. **Never rebuild the
    source from its tokens instead:** re-joining them spaces ``hashlib.md5`` out to
    ``hashlib . md5``, and every dotted pattern then goes quiet on a real call. A string keeps its
    prefix and quotes; only what sits between them goes. A source that will not tokenize comes back
    RAW -- over-reporting a hit is the safe direction for an absence claim, going quiet is not.

    Known limit: a pattern that names a string ARGUMENT (a quoted algorithm name, say) cannot fire
    under a code-only root, because the argument is blanked with every other literal. That limit is
    why only tooling roots are code-only.

    Known limit, kept on purpose (BACKLOG #2210): a pattern with ``\\s`` between quotes can fire on
    a blanked string, so it may over-report. No fill is neutral. Any non-space fill fires ``\\S``
    instead, and a non-space fill for a comment makes an end-anchored pattern go quiet on a real
    call that carries a trailing comment, which is the unsafe direction.
    """
    view, cut = _code_only_view(text)
    return text if cut is not None else view


def _code_only_view(text: str) -> tuple[str, int | None]:
    """The code-only view of ``text``, and where it stops being complete.

    The offset is ``None`` when the whole source tokenized. Otherwise tokenize stopped early: the
    view is blanked as far as the tokens it did yield, and the offset is where that ends, so past
    it the text is raw. :func:`_code_only` wants the raw fallback instead, because over-reporting a
    hit is the safe direction for the corpus. The INERT check wants the partial view, because a
    raw fallback would clear a mutation the view might hide, while a match that ends before the
    offset settles it.
    """
    line_starts = _line_starts(text)
    out = list(text)

    def offset(pos: tuple[int, int]) -> int:
        # ENDMARKER, and the NEWLINE tokenize adds to a source with no final newline, can sit past
        # the last character or one row past the last line.
        row, col = pos
        if row > len(line_starts):
            return len(text)
        return min(line_starts[row - 1] + col, len(text))

    def blank(lo: int, hi: int) -> None:
        for i in range(lo, hi):
            if out[i] not in "\r\n":
                out[i] = " "

    # A literal part runs to wherever the NEXT token starts, never to its own reported end. That
    # end is one column short when the part ends in a doubled brace: the token holds one brace
    # where the source has two (a CPython tokenize quirk). The next token's start has no such gap.
    literal: int | None = None
    done = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if literal is not None:
                blank(literal, offset(tok.start))
                literal = None
            if tok.type in _LITERAL_MIDDLES:
                literal = offset(tok.start)
                continue
            if tok.type == tokenize.COMMENT:
                blank(offset(tok.start), offset(tok.end))
            elif tok.type == tokenize.STRING:
                body = tok.string.lstrip("rRbBuUfFtT")
                quote = body[:3] if body[:3] in ('"""', "'''") else body[:1]
                opened = len(tok.string) - len(body) + len(quote)
                # Contents only: the prefix and both quotes stay, so the code shape around it holds.
                blank(offset(tok.start) + opened, offset(tok.end) - len(quote))
            done = offset(tok.end)
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
        return "".join(out), (done if literal is None else literal)
    return "".join(out), None


def _grep_count(pattern: str, texts: list[str]) -> int:
    rx = re.compile(pattern)
    return sum(1 for t in texts if rx.search(t))


# --- proving an absence by mutation (--prove-absences) --------------------------------------------
#
# check_absences proves a mutation is well-formed (its pattern fires on it). It cannot prove the
# mutation BITES: applied, does anything observable go red? A reintroduction raised into a swallowing
# handler passes every check in check_absences and changes nothing. This mode closes that hole by
# EXECUTING the claim — mutate a scratch copy of the tree, run the named observable, require it to go
# red — and it fails closed on every code that is not an honest test failure, so a typo'd node or an
# already-red observable can never masquerade as "the control bit". The whole pass runs inside a
# TemporaryDirectory scratch copy, so it never mutates `root` and never trips the committed-tree scan
# on itself.


def _scratch_ignore(dirpath: str, names: list[str]) -> set[str]:
    """Names to skip when copying `root` into the scratch tree. Beyond the usual VCS/venv/cache noise
    this refuses secrets and posture data — ``.env*``, ``*.db`` and its WAL sidecars (the local
    store), and the vault's ``docs/security`` tree (ADR 0156 §7). The vault runs this module against
    the REAL tree, so a scratch copy carrying those would spill them into a world-default temp dir,
    which CLAUDE.md §9 forbids this module reading at all. Public-repo runs never see them (no
    committed ``.env``/``*.db``, ``docs/security`` absent), so this is defence for the vault run."""
    ignored = set(
        shutil.ignore_patterns(
            ".git",
            ".venv",
            "__pycache__",
            "node_modules",
            ".env",
            ".env.*",
            "*.db",
            "*.db-wal",
            "*.db-shm",
        )(dirpath, names)
    )
    # `docs/security` is path-specific, not a basename glob: skip a `security` entry only directly
    # under `docs`, leaving any unrelated `security` elsewhere in the tree copied.
    if Path(dirpath).name == "docs" and "security" in names:
        ignored.add("security")
    return ignored


def _copy_scratch(root: Path, dest: Path) -> Path:
    """Copy `root` into `dest`, skipping VCS/venv/cache dirs and — defensively, for the vault run —
    secrets, the local store, and vault posture data (:func:`_scratch_ignore`). Never writes to
    `root`."""
    shutil.copytree(root, dest, ignore=_scratch_ignore)
    return dest


def _is_within_tree(rel: str) -> bool:
    """True only for a repo-relative path with no anchor and no ``..`` component — one that cannot
    escape the scratch copy when joined onto it. ``mutation_path`` and an anchor's ``path`` come from
    the authored scorecard, so they are untrusted for this purpose: an absolute or ``..``-bearing
    value is refused, not resolved.

    Read under BOTH path flavours, whatever the host: on Linux ``..\\x`` is one component and
    ``C:/x`` has no anchor, and the record is authored and checked on both (BACKLOG #5459)."""
    for p in (PurePosixPath(rel.replace("\\", "/")), PureWindowsPath(rel)):
        if p.is_absolute() or p.anchor or ".." in p.parts:
            return False
    return True


def _apply_mutation(scratch: Path, mutation_path: str, mutation: str) -> None:
    """Append the reintroduction to the scratch target — redefinition shadowing is what makes a
    well-formed reintroduction actually break an observable. Never called against `root`."""
    target = scratch / mutation_path
    with target.open("a", encoding="utf-8") as fh:
        fh.write("\n" + mutation + "\n")


def _run_node(scratch: Path, node_id: str, python: str, timeout: float) -> int:
    """Run one pytest node inside the scratch copy and return its exit code.

    Invoked with ``--rootdir <scratch>`` and ``cwd=scratch`` and ``-o addopts=`` so no repo
    ``conftest``/``pyproject``/addopts leaks into the child run, and ``-p no:cacheprovider`` so it
    writes nothing back. A timeout is treated as a non-{0,1} code — fail closed, never a proof.
    """
    try:
        proc = subprocess.run(  # nosec B603 B607 - fixed argv, no shell; python is sys.executable, node id is scorecard-authored not shell-interpreted
            [
                python,
                "-m",
                "pytest",
                "-q",
                "--rootdir",
                str(scratch),
                "-p",
                "no:cacheprovider",
                "-o",
                "addopts=",
                node_id,
            ],
            cwd=scratch,
            # Only the exit code is read, so the output is discarded rather than decoded: decoding
            # it in the locale code page could raise on a byte pytest printed (BACKLOG #5458).
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124  # non-zero and non-1: fails closed as a PROVE-ERROR, never counted as a proof
    return proc.returncode


def _handler_swallows(handler: ast.ExceptHandler) -> bool:
    """A handler that catches broadly (bare or ``Exception``/``BaseException``) with a log-only/``pass``
    body and no re-raise — the shape that eats a reintroduced exception."""
    caught = handler.type
    if not (
        caught is None
        or (isinstance(caught, ast.Name) and caught.id in {"Exception", "BaseException"})
    ):
        return False
    if any(isinstance(n, ast.Raise) for stmt in handler.body for n in ast.walk(stmt)):
        return False  # a re-raise is not a swallow
    return all(isinstance(stmt, (ast.Pass, ast.Expr)) for stmt in handler.body)


def _landing_swallows(source: str) -> bool:
    """True if `source` contains a ``try`` whose EVERY handler swallows (see :func:`_handler_swallows`).

    A coarse same-file heuristic — it proves nothing in general and cannot see a swallow in a caller.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    return any(
        isinstance(node, ast.Try)
        and bool(node.handlers)
        and all(_handler_swallows(h) for h in node.handlers)
        for node in ast.walk(tree)
    )


# --- pre-flight screens on the MUTATION itself ----------------------------------------------------
#
# The proving loop counts ``mutated == 1`` as "the control bit". That is only sound if the observable
# went red because of the SEMANTIC change the claim describes. Application is append-based, so a
# reintroduction breaks the target by REDEFINITION SHADOWING -- and two mutations that shadow nothing
# semantic still redden the observable, at exit 1, indistinguishably from a surgical proof:
#
#   * WRONG ARITY. ``def scan(p)`` reintroduced as ``def scan()`` raises ``TypeError`` at every call
#     site. Every test touching it fails, exit 1, counted as PROVED. The claim proved that calling a
#     function with the wrong number of arguments breaks it -- which is true of every function in the
#     repository and evidence about no control at all. This is the "wrecking ball that reads as a
#     surgical ablation" case, and it is not hypothetical here: the mutation is authored in a TOML
#     file in a DIFFERENT REPOSITORY from the signature it copies, with nothing keeping the two in
#     step (8 signature edits across the anchored surface in 149 commits).
#   * A MUTATION THAT DOES NOT PARSE. Appending invalid Python breaks import of the target. When the
#     observable imports it at module scope pytest reports a COLLECTION error (exit 2) and the
#     existing fail-closed branch catches it -- but an import inside the test body surfaces as an
#     ordinary test failure at exit 1, and is counted as a proof.
#
# NOT IMPLEMENTED, DELIBERATELY: a blanket refusal of ``raise`` in a mutation. That rule belongs to a
# schema of typed mutation kinds where an "ablate" limb weakens a control and must never throw. This
# module has no kinds -- every mutation is a REINTRODUCTION -- and a reintroduction that raises is an
# anticipated, legitimate shape: the static backstop above exists precisely to flag one landing in a
# swallowing handler, with two tests pinning that behaviour. Banning `raise` would delete the case the
# backstop was written for.


_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
_DefNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef


def _toplevel(tree: ast.Module) -> tuple[dict[str, _FunctionNode], set[str]]:
    """Top-level function signatures by name, plus every top-level name bound.

    TOP LEVEL ONLY, and that is the point rather than a simplification: the mutation is APPENDED to
    the module, so it can only shadow a module-level binding. This is the first of the two checks
    :func:`_screen_mutation` runs; the second, :func:`_run_block`, reads definitions under compound
    statements and inside a redefined class, and can only add refusals to this one.
    """
    sigs: dict[str, _FunctionNode] = {}
    bound: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            sigs[node.name] = node
            bound.add(node.name)
        elif isinstance(node, ast.ClassDef):
            bound.add(node.name)
        elif isinstance(node, ast.Assign):
            bound.update(t.id for t in node.targets if isinstance(t, ast.Name))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            bound.add(node.target.id)
    return sigs, bound


def _is_generator(fn: _FunctionNode) -> bool:
    """Whether `fn`'s OWN body yields. A nested function, lambda or class body is its own scope, so
    a ``yield`` there does not make `fn` a generator; their defaults, decorators and bases run in
    `fn`'s scope, so a ``yield`` in one of those does.
    """
    stack: list[ast.AST] = list(fn.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
            if not isinstance(node, ast.Lambda):
                stack.extend(node.decorator_list)
            continue
        if isinstance(node, ast.ClassDef):
            stack.extend([*node.decorator_list, *node.bases, *node.keywords])
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


#: Decorators that change what a call site gets back, by the origin a decorator expression resolves
#: to: a property for a method, a context manager for a value, a wrapper that hashes its arguments,
#: a stub that is never the live binding. A decorator that resolves to anything else, or to nothing
#: this screen can name, may come or go freely, because dropping one can BE the reintroduction (a
#: permission check written as a decorator), and a decorator the reading cannot name turns off the
#: decorator comparison for that def, unless the other side's decorators it cannot name are the same
#: ones (:meth:`_Reading.pair`). Two defs are still told apart by their outermost shape decorator
#: where neither side has another decorator above it, except a passthrough one, and that shape
#: decorator fixes what the name is bound to (:func:`_outer_decorator`, :meth:`_Reading.outer_mismatch`).
#: The class decorators here (a generated constructor)
#: are resolved too, but no check compares a class's decorators (:func:`_scope_mismatch`).
_SHAPE_DECORATORS: Final = frozenset(
    {
        "builtins.property",
        "builtins.staticmethod",
        "builtins.classmethod",
        "functools.cache",
        "functools.lru_cache",
        "functools.cached_property",
        "functools.singledispatch",
        "functools.singledispatchmethod",
        "contextlib.contextmanager",
        "contextlib.asynccontextmanager",
        "dataclasses.dataclass",
        "typing.overload",
        "typing_extensions.overload",
        "attr.s",
        "attr.attrs",
        "attr.define",
        "attr.frozen",
        "attr.mutable",
        "attrs.define",
        "attrs.frozen",
        "attrs.mutable",
        "pytest.fixture",
    }
)
#: Shape decorators that give a call site the same thing: ``cache`` is ``lru_cache(maxsize=None)``,
#: and ``typing_extensions`` re-exports ``typing``'s ``overload``.
_SAME_SHAPE: Final = {
    "functools.cache": "functools.lru_cache",
    "typing_extensions.overload": "typing.overload",
}
#: The builtins a bare name resolves to while nothing in its scope has rebound it.
_SHAPE_BUILTINS: Final = frozenset({"property", "staticmethod", "classmethod"})
#: The property accessor decorators, ``@x.setter`` and its siblings.
_ACCESSORS: Final = frozenset({"setter", "getter", "deleter"})
#: The prefix of a binding's origin that names a MODULE rather than an object in one.
_MODULE: Final = "module:"
#: :attr:`_Reading.outer` for a decorator :func:`_outer_decorator` cannot read a shape from.
_UNNAMED: Final = "?"
#: Decorators that hand back the object they are given where they do not raise, so
#: :attr:`_Reading.outer` passes over them. ``functools.wraps`` does so only once it is called.
_PASSTHROUGH_DECORATORS: Final = frozenset(
    {
        "functools.wraps",
        "abc.abstractmethod",
        "typing.final",
        "typing.override",
        "typing_extensions.final",
        "typing_extensions.override",
    }
)
#: Decorators that may be called first, the call returning the decorator itself.
_CALLED_DECORATORS: Final = frozenset({"functools.wraps", "functools.lru_cache", "pytest.fixture"})
#: Shape decorators :attr:`_Reading.outer` reads as :data:`_UNNAMED`. ``singledispatch`` returns a
#: function that may call an implementation registered on it in place of what it wraps, chosen by
#: an argument's type. ``singledispatchmethod`` returns a descriptor that is not itself callable;
#: read through a class or an instance, it gives a callable that dispatches that way.
_DELEGATING_DECORATORS: Final = frozenset(
    {"functools.singledispatch", "functools.singledispatchmethod"}
)


def _lru_cache_factory(call: ast.Call) -> bool:
    """Whether a call of ``lru_cache`` returns a decorator rather than a cache wrapper around its
    argument: no ``**`` mapping, and every positional argument and ``maxsize`` is a literal number
    or ``None``."""
    if any(k.arg is None for k in call.keywords):
        return False
    sizes = [*call.args, *(k.value for k in call.keywords if k.arg == "maxsize")]
    return all(
        isinstance(s, ast.Constant) and (s.value is None or isinstance(s.value, int)) for s in sizes
    )


def _outer_decorator(
    decorators: list[ast.expr], origins: list[str | None], rebound: frozenset[str] = frozenset()
) -> str | None:
    """The outermost of `decorators` that is not a passthrough one (:data:`_PASSTHROUGH_DECORATORS`):
    its origin if it is a shape decorator that fixes what the name is bound to, else
    :data:`_UNNAMED`; ``None`` if there is none. Read as :data:`_UNNAMED`, at least: a decorator
    called where it is not one of :data:`_CALLED_DECORATORS`, or such a one left uncalled where only
    its call decorates (``functools.wraps``); a call of a call; ``lru_cache`` given anything but a
    size (:func:`_lru_cache_factory`); and a decorator naming any of `rebound`, the names an
    enclosing loop body binds, whose origin on a later pass the reading never sees."""
    for decorator, origin in zip(decorators, origins, strict=True):
        call = decorator if isinstance(decorator, ast.Call) else None
        if origin is None or (call is not None and origin not in _CALLED_DECORATORS):
            return _UNNAMED
        if call is not None and not isinstance(call.func, (ast.Name, ast.Attribute)):
            return _UNNAMED
        if origin == "functools.wraps" and call is None:
            return _UNNAMED
        if origin == "functools.lru_cache" and call is not None and not _lru_cache_factory(call):
            return _UNNAMED
        if _ANY_NAME in rebound or any(
            isinstance(n, ast.Name) and n.id in rebound for n in ast.walk(decorator)
        ):
            return _UNNAMED
        if origin in _PASSTHROUGH_DECORATORS:
            continue
        if origin in _SHAPE_DECORATORS and origin not in _DELEGATING_DECORATORS:
            return origin
        return _UNNAMED
    return None


@dataclass
class _ScopeState:
    """One scope at one point of a straight-line reading of its statements.

    ``defs`` maps a name to the ``def`` and ``class`` statements that may still be what it is bound
    to, or to ``None`` when some live binding of it is not one (an import or an assignment), which
    leaves nothing to compare it against. ``bindings`` maps a name to the origin a decorator naming
    it resolves to (``"functools.cache"``, ``"module:functools"``), or to ``None`` for anything else.
    A ``from m import *`` is read as rebinding every name already bound, and not the builtins.
    """

    defs: dict[str, tuple[_DefNode, ...] | None] = field(default_factory=dict)
    bindings: dict[str, str | None] = field(default_factory=dict)

    def copy(self) -> _ScopeState:
        return _ScopeState(dict(self.defs), dict(self.bindings))

    def lookup(self, name: str) -> str | None:
        if name in self.bindings:
            return self.bindings[name]
        if name in _SHAPE_BUILTINS:
            return f"builtins.{name}"
        return None

    def bind(self, name: str, origin: str | None = None) -> None:
        """`name` rebound to something other than a ``def`` or ``class``."""
        self.bindings[name] = origin
        self.defs[name] = None


@dataclass
class _Reading:
    """What :func:`_run_block` records about each ``def`` and ``class`` it reaches: the shape
    decorators it resolved for it at the point it ran, the ones it could not name, and each class
    body's final scope."""

    decorators: dict[_DefNode, tuple[str, ...]] = field(default_factory=dict)
    #: Each def's decorators that resolved to nothing, by :func:`_unknown_key`, sorted.
    unknown: dict[_DefNode, tuple[str, ...]] = field(default_factory=dict)
    #: Each function def's outermost decorator that is not a passthrough one, by
    #: :func:`_outer_decorator`.
    outer: dict[_DefNode, str | None] = field(default_factory=dict)

    def outer_mismatch(
        self, m: _DefNode, s: _DefNode, *, method: bool = True
    ) -> tuple[str | None, str | None] | None:
        """`m`'s and `s`'s :attr:`outer` decorators where they tell the two shapes apart, else
        ``None``.

        They do where they are two different shape decorators, after :data:`_SAME_SHAPE`, or a
        shape decorator and none: with only passthrough decorators above it, the shape decorator
        applied last is what the name is bound to the result of, whatever is applied under it. Any
        other decorator may make that binding anything, so where one is outermost on either side
        this tells nothing, and :meth:`pair` decides (BACKLOG #5590). Outside a class, where
        `method` is false, a ``staticmethod`` is called as the function under it is, so it is
        read as none. A def with no shape decorator is read as none even where Python itself wraps
        it, as ``type()`` makes an undecorated ``__new__`` a staticmethod, so two defs this tells
        apart can bind the same thing."""
        if m not in self.outer or s not in self.outer:
            return None
        mo, so = self.outer[m], self.outer[s]
        if _UNNAMED in (mo, so):
            return None
        shapes = [
            None if o == "builtins.staticmethod" and not method else _SAME_SHAPE.get(o or "", o)
            for o in (mo, so)
        ]
        return None if shapes[0] == shapes[1] else (mo, so)

    def pair(self, m: _DefNode, s: _DefNode) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """The decorators to compare for `m` against `s`, or none.

        Decorators that did not resolve cancel where both sides hold the same ones, the same text
        naming the same bindings (:func:`_unknown_key`), and the shape decorators beside them are
        compared. Where the two sides' unresolved decorators differ, or a side was never read,
        neither is compared, as before decorators were compared at all (BACKLOG #5590)."""
        if m not in self.decorators or s not in self.decorators:
            return (), ()
        if self.unknown.get(m, ()) != self.unknown.get(s, ()):
            return (), ()
        return self.decorators[m], self.decorators[s]

    def both_static(self, m: _DefNode, s: _DefNode) -> bool:
        """Whether `m` and `s` each carry a decorator this reading resolved to ``staticmethod``,
        whether or not :meth:`pair` compares their decorators."""
        return all("builtins.staticmethod" in self.decorators.get(n, ()) for n in (m, s))

    classes: dict[ast.ClassDef, _ScopeState] = field(default_factory=dict)
    #: Each def decorated as an accessor of a binding this reading sees is not a property, by the
    #: text of that binding (:func:`_is_accessor`).
    not_accessors: dict[_DefNode, str] = field(default_factory=dict)
    #: Each def decorated as an accessor of a property reached through another name
    #: (``@Base.x.setter``), which binds a property (:func:`_is_accessor`).
    accessors: set[_DefNode] = field(default_factory=set)
    #: The members of each class with a decorator, a metaclass or another keyword, any of which may
    #: rebind them.
    wrapped: set[_DefNode] = field(default_factory=set)
    #: Each attribute name either source stores or deletes on anything (:func:`_not_a_property`).
    attr_stores: frozenset[str] = frozenset()
    #: Whether either source calls anything named ``setattr``, ``delattr`` or ``__setattr__``.
    any_setattr: bool = False
    #: Whether to read an accessor reached through another name (``@Base.x.setter``) as binding
    #: nothing: not compared, leaving the name bound as it was before it, as the screen read it
    #: before BACKLOG #5590's accessor change. :func:`_screen_mutation` reads a second time this
    #: way, so that no mutation passes that such a reading refuses.
    legacy_accessors: bool = False
    #: At least some of the names whose origin at a def may not be the one this reading resolves:
    #: those the loops enclosing the statement being read may bind (:func:`_loop_bound`), and those
    #: any function declares ``global``, which a call may rebind at any point. A name rebound
    #: through ``globals()``, ``exec`` or any other route this reading does not see is not here.
    loop_bound: frozenset[str] = frozenset()


#: In :func:`_loop_bound`, a ``from m import *``, which may bind any name.
_ANY_NAME: Final = "*"


def _loop_bound(body: list[ast.stmt]) -> frozenset[str]:
    """A superset of the names the statements in `body` may bind: every name stored, defined or
    declared ``global`` or ``nonlocal`` anywhere in them, nested scopes, a loop's target and its
    ``else`` included, and every name an import there mentions; :data:`_ANY_NAME` stands for all
    of them."""
    names: set[str] = set()
    for stmt in body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                names.add(node.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    names.add(_ANY_NAME if alias.name == "*" else alias.asname or alias.name)
                    names.add(alias.name.split(".")[0])
            elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                names.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                names.add(node.rest)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                names.update(node.names)
    return frozenset(names)


def _resolve(expr: ast.expr, state: _ScopeState) -> str | None:
    """The origin `expr` names in `state`, ignoring a call's arguments; ``None`` if unknown."""
    if isinstance(expr, ast.Call):
        return _resolve(expr.func, state)
    if isinstance(expr, ast.Name):
        return state.lookup(expr.id)
    if isinstance(expr, ast.Attribute):
        base = _resolve(expr.value, state)
        if base is not None and base.startswith(_MODULE):
            return f"{base.removeprefix(_MODULE)}.{expr.attr}"
    return None


def _merge(states: list[_ScopeState]) -> _ScopeState:
    """The scope after exactly one of `states`' paths ran. A name keeps every definition any path
    leaves live, or becomes ``None`` if any path leaves it bound to something else; a binding keeps
    its origin only where every path that binds it agrees on it."""
    out = _ScopeState()
    for name in dict.fromkeys(n for s in states for n in s.defs):
        entries = [s.defs[name] for s in states if name in s.defs]
        if any(e is None for e in entries):
            out.defs[name] = None
            continue
        alts: list[_DefNode] = []
        for entry in entries:
            assert entry is not None
            alts.extend(d for d in entry if not any(d is a for a in alts))
        out.defs[name] = tuple(alts)
    for name in dict.fromkeys(n for s in states for n in s.bindings):
        origins = {s.lookup(name) for s in states if name in s.bindings or name in _SHAPE_BUILTINS}
        out.bindings[name] = origins.pop() if len(origins) == 1 else None
    return out


def _is_type_checking(test: ast.expr) -> bool:
    """``TYPE_CHECKING`` or ``typing.TYPE_CHECKING``, false at runtime."""
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _target_names(target: ast.AST) -> list[str]:
    """The names an assignment, loop, ``with`` or ``match`` target binds."""
    out: list[str] = []
    for node in ast.walk(target):
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            out.append(node.id)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            out.append(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            out.append(node.rest)
    return out


_WALRUS_SKIP: Final = frozenset({"body", "orelse", "finalbody", "handlers", "cases"})


def _bind_walrus(node: ast.stmt, state: _ScopeState) -> None:
    """A ``:=`` in `node`'s own expressions binds in this scope; its nested blocks run later, and
    a lambda body is a scope of its own, though its defaults are evaluated here."""
    for name, value in ast.iter_fields(node):
        if name not in _WALRUS_SKIP:
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, ast.AST):
                    _bind_walrus_in(item, state)


def _bind_walrus_in(expr: ast.AST, state: _ScopeState) -> None:
    """:func:`_bind_walrus` for one expression."""
    stack: list[ast.AST] = [expr]
    while stack:
        item = stack.pop()
        if isinstance(item, ast.NamedExpr):
            state.bind(item.target.id)
        if isinstance(item, ast.Lambda):
            stack.extend(item.args.defaults)
            stack.extend(d for d in item.args.kw_defaults if d is not None)
            continue
        stack.extend(ast.iter_child_nodes(item))


def _scope_for(name: str, state: _ScopeState, outer: _ScopeState | None) -> _ScopeState:
    """The scope a name read in `state` resolves in: `state` where it binds the name or is the
    module scope, else the module scope `outer` (a class body sees its own names, then the
    module's)."""
    return state if name in state.defs or outer is None else outer


def _property_shape(node: _DefNode, reading: _Reading) -> bool | None:
    """Whether `node` binds a property as this reading sees it: ``True`` for a def whose outermost
    decorator other than a passthrough one is ``property`` and for an accessor reached through
    another name (:attr:`_Reading.accessors`), ``False`` for a class or a def whose such decorator
    is named and is not ``property``, and ``None`` where that decorator cannot be named."""
    if node in reading.accessors:
        return True
    if isinstance(node, ast.ClassDef):
        return False
    outer = reading.outer.get(node, _UNNAMED)
    if outer == _UNNAMED:
        return None
    return outer == "builtins.property"


def _not_a_property(
    base: ast.expr, name: str, state: _ScopeState, outer: _ScopeState | None, reading: _Reading
) -> bool:
    """Whether ``base.name`` is, as this reading sees it, not a property: `base` is a name whose
    every live binding is a class this reading ran, with no base, decorator, metaclass or other
    keyword, and in each such class's own scope every live ``name`` is a def :func:`_property_shape`
    reads as not a property. Where any of that cannot be read this is ``False``, at least for a
    class with a base (it may inherit ``name``, a metaclass or an ``__init_subclass__``), a member
    bound by assignment or as a nested class, an imported class, and where either source stores an
    attribute named ``name`` on anything or calls anything named ``setattr``, ``delattr`` or
    ``__setattr__``. Other routes that rebind a class member, at least ``exec`` and a write
    through ``vars()`` in a class body, are not seen."""
    if not isinstance(base, ast.Name):
        return False
    if reading.any_setattr or name in reading.attr_stores:
        return False
    classes = _scope_for(base.id, state, outer).defs.get(base.id)
    if not classes:
        return False
    for cls in classes:
        if (
            not isinstance(cls, ast.ClassDef)
            or cls not in reading.classes
            or cls.bases
            or cls.decorator_list
            or cls.keywords
        ):
            return False
        entry = reading.classes[cls].defs.get(name)
        if not entry:
            return False
        if any(
            isinstance(e, ast.ClassDef) or _property_shape(e, reading) is not False for e in entry
        ):
            return False
    return True


def _accessor_decorators(node: _FunctionNode) -> list[ast.Attribute]:
    """`node`'s ``@<expr>.setter``, ``.getter`` and ``.deleter`` decorators."""
    return [d for d in node.decorator_list if isinstance(d, ast.Attribute) and d.attr in _ACCESSORS]


def _is_accessor(
    node: _FunctionNode, state: _ScopeState, reading: _Reading, outer: _ScopeState | None = None
) -> bool:
    """A ``@x.setter``, ``@x.getter`` or ``@x.deleter`` def named ``x`` while every live ``x`` in
    this scope is a def decorated as a builtin property: it adds an accessor to that property, so
    it does not replace the property's shape.

    One whose decorator reaches ``x`` through another name (``@Base.x.setter``), the shape of an
    override of one accessor of an inherited property, binds a property built on that one: it is
    recorded in :attr:`_Reading.accessors` and replaces what ``x`` was bound to, and
    :func:`_node_mismatch` compares it with a live definition by whether each binds a property.

    Where this reading can see that the binding the accessor decorator reads is not a property
    (:func:`_not_a_property`), the def is not an accessor: it is recorded in
    :attr:`_Reading.not_accessors`, and :func:`_screen_mutation` refuses a mutation that holds
    one (BACKLOG #5590)."""
    decorators = _accessor_decorators(node)
    reached = [
        d.value.value
        for d in decorators
        if isinstance(d.value, ast.Attribute) and d.value.attr == node.name
    ]
    if reached and reading.legacy_accessors:
        return True
    if reached:
        for base in reached:
            if _not_a_property(base, node.name, state, outer, reading):
                reading.not_accessors[node] = f"{ast.unparse(base)}.{node.name}"
                return False
        if node.decorator_list[0] in decorators:
            reading.accessors.add(node)
            return False
        return True  # a decorator above the accessor may bind anything: not compared, as before
    entry = state.defs.get(node.name)
    if not entry:
        return False
    if not any(isinstance(d.value, ast.Name) and d.value.id == node.name for d in decorators):
        return False
    if all(
        e in reading.accessors
        or (
            not isinstance(e, ast.ClassDef) and "builtins.property" in reading.decorators.get(e, ())
        )
        for e in entry
    ):
        return True
    if all(
        not isinstance(e, ast.ClassDef)
        and _property_shape(e, reading) is False
        and "builtins.property" not in reading.decorators.get(e, ())
        and not (reading.any_setattr or node.name in reading.attr_stores)
        for e in entry
    ):
        reading.not_accessors[node] = node.name
    return False


def _unknown_key(
    decorator: ast.expr, node: _DefNode, state: _ScopeState, outer: _ScopeState | None
) -> str:
    """A decorator that resolved to nothing, as its ``ast.dump`` text and the ``def`` or ``class``
    statements still live for each name in it. Where a name is bound otherwise (an import, an
    assignment), or not in this scope or the module scope at all, a rebinding of it between the
    target and the mutation cannot be seen, so the key is `node`'s own and matches no other def's.
    """
    names: list[str] = []
    for sub in ast.walk(decorator):
        if isinstance(sub, ast.Name):
            entry = _scope_for(sub.id, state, outer).defs.get(sub.id)
            if not entry:
                return f"@{id(node)}"
            names.append(f"{sub.id}=" + ",".join(str(id(e)) for e in entry))
    return f"{ast.dump(decorator)} {' '.join(names)}"


def _has_break(body: list[ast.stmt]) -> bool:
    """Whether `body` holds a ``break`` or ``continue`` of its own loop, not one of a nested loop:
    either can end the loop's last pass partway."""
    stack = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Break, ast.Continue)):
            return True
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            stack.extend(node.orelse)  # a break in a nested loop's else ends THIS loop
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        for name in ("body", "orelse", "finalbody"):
            stack.extend(getattr(node, name, ()))
        stack.extend(s for h in getattr(node, "handlers", ()) for s in h.body)
        stack.extend(s for c in getattr(node, "cases", ()) for s in c.body)
    return False


def _run_block(
    body: list[ast.stmt],
    state: _ScopeState,
    reading: _Reading,
    outer: _ScopeState | None = None,
    *,
    generous: bool = False,
    sink: list[_ScopeState] | None = None,
) -> _ScopeState:
    """`state` after `body` runs, one statement at a time, as the second check of
    :func:`_screen_mutation` reads it.

    In sequence a later ``def`` or ``class`` replaces an earlier one. Each alternative of a compound
    statement leaves its own definitions possible: both arms of an ``if``; a ``try``'s body with its
    ``else``, and each handler after a prefix of the body, then its ``finally``; a loop that breaks
    after its body, or runs or skips its body and then runs its ``else``; each ``match`` case, or
    none. An ``if TYPE_CHECKING:`` body is read as never running, so only its ``else`` counts, and
    the reverse for ``if not TYPE_CHECKING:``. A property accessor def does not replace the property
    (:func:`_is_accessor`). A decorator is resolved at the point its ``def`` runs.

    The TARGET is read `generous`ly: each prefix of a ``with`` body, of a loop body that holds a ``break`` or ``continue``, and of a
    ``try`` body,
    at any depth inside it, is a live alternative too. The mutation is read without them: a ``with``
    body is read as running whole, and a handler follows only a prefix of the ``try`` body's own
    statements.

    A class body is read when its ``class`` statement runs, in a scope of its own that starts from
    the enclosing module scope's bindings (`outer`, or `state` at module level). A function body is
    never entered: it binds nothing in this scope until it is called, except a name it declares
    ``global``, which is read as rebound to an unknown value from the point the function is defined.
    """
    state = state.copy()
    for node in body:
        if sink is not None:
            sink.append(state.copy())
        state = _run_stmt(node, state, reading, outer, generous=generous, sink=sink)
    return state


def _run_stmt(
    node: ast.stmt,
    state: _ScopeState,
    reading: _Reading,
    outer: _ScopeState | None,
    *,
    generous: bool = False,
    sink: list[_ScopeState] | None = None,
) -> _ScopeState:
    """:func:`_run_block` for one statement. May update `state` in place; returns the result."""
    _bind_walrus(node, state)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        origins = [_resolve(d, state) for d in node.decorator_list]
        reading.unknown[node] = tuple(
            sorted(
                _unknown_key(d, node, state, outer)
                for d, o in zip(node.decorator_list, origins, strict=True)
                if o is None
            )
        )
        reading.decorators[node] = tuple(
            _SAME_SHAPE.get(origin, origin) for origin in origins if origin in _SHAPE_DECORATORS
        )
        if not isinstance(node, ast.ClassDef):
            reading.outer[node] = _outer_decorator(node.decorator_list, origins, reading.loop_bound)
        if outer is None:  # a `global` anywhere inside binds a MODULE name, never a class member
            for sub in ast.walk(node):
                if isinstance(sub, ast.Global):
                    for name in sub.names:
                        state.bind(name)
        if isinstance(node, ast.ClassDef):
            module = outer if outer is not None else state
            fresh = _ScopeState(bindings=dict(module.bindings))
            reading.classes[node] = _run_block(node.body, fresh, reading, module, generous=generous)
            if node.decorator_list or node.keywords:
                reading.wrapped.update(
                    d for entry in reading.classes[node].defs.values() if entry for d in entry
                )
        elif _is_accessor(node, state, reading, outer):
            return state
        state.defs[node.name] = (node,)
        state.bindings[node.name] = None
    elif isinstance(node, ast.Import):
        for alias in node.names:
            if alias.asname:
                state.bind(alias.asname, _MODULE + alias.name)
            else:
                head = alias.name.split(".")[0]
                state.bind(head, _MODULE + head)
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            if alias.name == "*":
                for name in list(state.bindings):
                    state.bind(name)
                for name in list(state.defs):
                    state.defs[name] = None
                continue
            origin = f"{node.module}.{alias.name}" if not node.level and node.module else None
            state.bind(alias.asname or alias.name, origin)
    elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        if isinstance(node, ast.AnnAssign) and value is None:
            return state  # an annotation alone binds nothing
        origin = (
            _resolve(value, state)
            if isinstance(node, ast.Assign) and isinstance(value, (ast.Name, ast.Attribute))
            else None
        )
        for target in targets:
            for name in _target_names(target):
                state.bind(name, origin if isinstance(target, ast.Name) else None)
    elif isinstance(node, ast.TypeAlias):
        for name in _target_names(node.name):
            state.bind(name)
    elif isinstance(node, ast.Delete):
        for target in node.targets:
            for name in _target_names(target):
                state.bind(name)
    elif isinstance(node, ast.If):
        if _is_type_checking(node.test):
            return _run_block(node.orelse, state, reading, outer, generous=generous, sink=sink)
        if (
            isinstance(node.test, ast.UnaryOp)
            and isinstance(node.test.op, ast.Not)
            and _is_type_checking(node.test.operand)
        ):
            return _run_block(node.body, state, reading, outer, generous=generous, sink=sink)
        return _merge(
            [
                _run_block(node.body, state, reading, outer, generous=generous, sink=sink),
                _run_block(node.orelse, state, reading, outer, generous=generous, sink=sink),
            ]
        )
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        for item in node.items:
            if item.optional_vars is not None:
                for name in _target_names(item.optional_vars):
                    state.bind(name)
        if not generous:
            return _run_block(node.body, state, reading, outer, generous=generous, sink=sink)
        cut: list[_ScopeState] = []
        whole = _run_block(node.body, state, reading, outer, generous=generous, sink=cut)
        if sink is not None:
            sink.extend(cut)
        return _merge([whole, *cut])  # an __exit__ that suppresses ends the body at any prefix
    elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
        if not isinstance(node, ast.While):
            for name in _target_names(node.target):
                state.bind(name)
        cut = []
        # The body is read once, as its first pass: a decorator there that names anything the loop
        # binds may resolve otherwise on a later pass.
        enclosing = reading.loop_bound
        reading.loop_bound = enclosing | _loop_bound([node])
        try:
            ran = _run_block(
                node.body, state, reading, outer, generous=generous, sink=cut if generous else sink
            )
        finally:
            reading.loop_bound = enclosing
        if generous and sink is not None:
            sink.extend(cut)
        broke = cut if generous and _has_break(node.body) else []
        # The else is read ONCE, from the merged entry states, so nested loop-elses cost linearly.
        return _merge(
            [
                ran,
                *broke,
                _run_block(
                    node.orelse, _merge([ran, state]), reading, outer, generous=generous, sink=sink
                ),
            ]
        )
    elif isinstance(node, (ast.Try, ast.TryStar)):
        if generous:
            cut = []
            whole = _run_block(node.body, state, reading, outer, generous=generous, sink=cut)
            prefixes = [*cut, whole]
            if sink is not None:
                sink.extend(cut)
        else:
            prefixes = [state]
            for stmt in node.body:
                prefixes.append(_run_stmt(stmt, prefixes[-1].copy(), reading, outer))
        alternatives = [
            _run_block(node.orelse, prefixes[-1], reading, outer, generous=generous, sink=sink)
        ]
        partial = _merge(prefixes)
        for handler in node.handlers:
            caught = partial.copy()
            if handler.name:
                caught.bind(handler.name)
            alternatives.append(
                _run_block(handler.body, caught, reading, outer, generous=generous, sink=sink)
            )
        return _run_block(
            node.finalbody, _merge(alternatives), reading, outer, generous=generous, sink=sink
        )
    elif isinstance(node, ast.Match):
        cases = []
        for case in node.cases:
            matched = state.copy()
            for name in _target_names(case.pattern):
                matched.bind(name)
            if case.guard is not None:
                _bind_walrus_in(case.guard, matched)
            cases.append(
                _run_block(case.body, matched, reading, outer, generous=generous, sink=sink)
            )
        return _merge([*cases, state])
    return state


#: The name of each field :func:`_signature` returns, in its order, for the refusal message.
_SIGNATURE_FIELDS: Final = (
    "async",
    "generator",
    "decorators",
    "positional-only",
    "positional",
    "keyword-only",
    "*args",
    "**kwargs",
    "positional defaults",
    "keyword-only defaults",
)


def _signature(
    fn: _FunctionNode,
    decorators: tuple[str, ...] = (),
    *,
    method: bool = False,
    static: bool | None = None,
    star_bound: bool = False,
) -> tuple[object, ...]:
    """The call-compatible shape of a signature, one value per :data:`_SIGNATURE_FIELDS` entry:
    what a CALL SITE can observe, and some things no call sees, at least the names of the ``*args``
    and ``**kwargs`` parameters.

    Parameter NAMES are included, not just counts -- renaming a parameter a call can pass by keyword
    breaks every keyword call that names it, which is the same wrecking-ball failure as a wrong
    count and is invisible to an arity-only comparison. The other names are compared too, except
    the first parameter of a method this screen does not read as static (below). Default
    values are compared by PRESENCE and never by value: a mutation legitimately changes what a default
    IS (that can be the whole reintroduction), while changing which parameters carry one moves the
    arity. Positional defaults always trail, so their count fixes which parameters carry one;
    keyword-only defaults do not, so each keyword-only parameter's presence is recorded in order --
    moving a default from one to another keeps the count and breaks a call that omitted the other.

    ``async`` is part of the shape too: a plain caller of an ``async def`` gets a coroutine it never
    runs, and an awaiting caller of a ``def`` gets a non-awaitable, so a swap breaks every call site
    with every parameter intact (BACKLOG #5590). Being a GENERATOR is part of it for the same
    reason: a caller of a function that now yields gets a generator object in place of its value.
    So are `decorators`, the shape decorators :func:`_run_block` resolved for `fn`
    (:data:`_SHAPE_DECORATORS`), which change what the name is bound to.

    For a ``method`` this screen does not read as a ``staticmethod``, the first parameter is left
    uncompared: neither its name nor whether it is positional-only is part of the shape (``self``,
    ``this`` and ``self, /`` are one shape); it is recorded as a leading ``<bound>``. That includes
    ``__new__``, which has no ``staticmethod`` decorator to read. A caller can pass that parameter,
    as ``C.m(obj)`` or ``C.__new__(C)`` do, and by keyword, so renaming it, ``cls`` to ``klass``
    for example, can break such a call and still pass this screen. With `star_bound`, such a
    method with no positional parameter but a ``*args`` records a ``<bound>`` too, since ``*args``
    takes the bound argument: :func:`_node_mismatch` reads a mutation's ``def m(*args)`` as
    standing for a live ``def m(self, *args)`` that way, though a call passing ``self=`` by keyword
    breaks on the first. `static` says whether to read
    `fn` as a ``staticmethod``; when it is ``None``, whether `decorators` holds
    ``builtins.staticmethod`` says.
    """
    args = fn.args
    posonly = [p.arg for p in args.posonlyargs]
    positional = [p.arg for p in args.args]
    if static is None:
        static = "builtins.staticmethod" in decorators
    if method and not static:
        if posonly or positional:
            (posonly if posonly else positional).pop(0)
            posonly.insert(0, "<bound>")
        elif star_bound and args.vararg:
            # ``def m(*args)`` takes the bound argument as ``args[0]`` (BACKLOG #5590).
            posonly.insert(0, "<bound>")
    return (
        isinstance(fn, ast.AsyncFunctionDef),
        _is_generator(fn),
        decorators,
        tuple(posonly),
        tuple(positional),
        tuple(p.arg for p in args.kwonlyargs),
        args.vararg.arg if args.vararg else None,
        args.kwarg.arg if args.kwarg else None,
        len(args.defaults),
        tuple(d is not None for d in args.kw_defaults),
    )


def _signature_clause(
    qual: str, path: str, mine: tuple[object, ...], live: tuple[object, ...]
) -> str:
    return (
        f"redefines {qual}() with a different signature than {path} declares "
        f"(({', '.join(_SIGNATURE_FIELDS)}) = {mine} vs {live})"
    )


class _OuterClause(str):
    """A refusal clause from :func:`_outer_clause` or :func:`_accessor_clause`. It carries its own
    `tail`, because the tail :func:`_screen_mutation` gives a signature clause is not true of it."""

    tail: str


def _outer_clause(qual: str, path: str, outer: tuple[str | None, str | None]) -> _OuterClause:
    """The refusal for two defs whose outermost shape decorators differ. It names the two
    decorators compared and nothing about what either binds the name to: this screen does not read
    that, and the two can bind the same thing, as where one side writes the ``staticmethod``
    Python's ``type()`` already puts around an undecorated ``__new__``."""
    mine, live = (f"shape decorator {o}" if o else "no shape decorator" for o in outer)
    clause = _OuterClause(
        f"redefines {qual}() with {mine} as its outermost decorator, passthrough decorators "
        f"aside, where {path} has {live} (as this screen resolves them)"
    )
    clause.tail = (
        "For this definition the screen reads those outermost shape decorators as different, and "
        "it may not have compared the rest of the signature. Where the name, or a class that holds "
        "it, has more than one live definition, each of the others was refused too, perhaps for "
        "another reason or on another member. It does not "
        "read what either definition binds the name to when it runs, so the two may bind the same "
        "thing. Copy the live signature and decorators; the mutation lives in a different "
        "repository from the symbol it shadows, so nothing else keeps the two in step"
    )
    return clause


def _accessor_clause(qual: str, binding: str) -> _OuterClause:
    """The refusal for a def decorated as an accessor of `binding`, which the reading sees is not
    a property."""
    clause = _OuterClause(
        f"decorates {qual}() as an accessor of {binding}, which this screen reads as not a property"
    )
    clause.tail = (
        "A setter, getter or deleter decorator read from something other than a property can raise "
        "where the class is built, before any call runs, so the observable may go red for that and "
        "not for the reintroduction. Decorate the def as the live definition does; the mutation "
        "lives in a different repository from the symbol it shadows, so nothing else keeps the two "
        "in step"
    )
    return clause


def _accessor_shape_clause(qual: str, path: str, mine_is_property: bool | None) -> _OuterClause:
    """The refusal for an accessor reached through another name compared with a live definition
    that does not bind a property, or the reverse."""
    mine, live = (
        ("a property", "something that is not a property")
        if mine_is_property
        else ("something that is not a property", "a property")
    )
    clause = _OuterClause(
        f"redefines {qual}() so that it binds {mine} where {path} binds {live}, one side through "
        "an accessor decorator such as @Base.x.setter (as this screen resolves them)"
    )
    clause.tail = (
        "A call that reads the member as a value or calls it may get something else, so the "
        "observable may go red for that change and not for the reintroduction. Copy the live "
        "decorators; the mutation lives in a different repository from the symbol it shadows, so "
        "nothing else keeps the two in step"
    )
    return clause


def _node_mismatch(
    m: _DefNode, s: _DefNode, qual: str, path: str, reading: _Reading, *, method: bool
) -> str | None:
    """Why definition `m` cannot stand in for live definition `s`, or ``None`` if it can."""
    if isinstance(m, ast.ClassDef) != isinstance(s, ast.ClassDef):
        return (
            f"redefines {qual} as a class where {path} defines a function"
            if isinstance(m, ast.ClassDef)
            else f"redefines {qual}() as a function where {path} defines a class"
        )
    if isinstance(m, ast.ClassDef) and isinstance(s, ast.ClassDef):
        return _scope_mismatch(
            reading.classes[m].defs, reading.classes[s].defs, f"{qual}.", path, reading, method=True
        )
    assert not isinstance(m, ast.ClassDef) and not isinstance(s, ast.ClassDef)
    if m in reading.accessors or s in reading.accessors:
        # An accessor reached through another name binds a property whose getter and setter
        # signatures differ by design, so only whether each side binds a property is compared.
        # Where either source stores an attribute of that name, or calls setattr or delattr, the
        # reading cannot tell what a class member of that name ends up bound to.
        # So can a class decorator or metaclass around either.
        if (
            m in reading.wrapped
            or s in reading.wrapped
            or reading.any_setattr
            or m.name in reading.attr_stores
        ):
            return None
        shapes = (_property_shape(m, reading), _property_shape(s, reading))
        if None in shapes or shapes[0] == shapes[1]:
            return None
        return _accessor_shape_clause(qual, path, shapes[0])
    outer = reading.outer_mismatch(m, s, method=method)
    if outer is not None:
        return _outer_clause(qual, path, outer)
    mdecs, sdecs = reading.pair(m, s)
    static = reading.both_static(m, s) or None
    mine = _signature(m, mdecs, method=method, static=static)
    live = _signature(s, sdecs, method=method, static=static)
    if mine != live and method:
        # ``def m(*args)`` takes every call ``def m(self, *args)`` takes, so the mutation's
        # ``*args`` may stand for the live bound parameter; not the reverse, since
        # ``def m(self, *args)`` refuses the call ``C.m()`` that ``def m(*args)`` takes.
        folded = _signature(m, mdecs, method=method, static=static, star_bound=True)
        if folded == live:
            return None
    return None if mine == live else _signature_clause(qual, path, mine, live)


def _scope_mismatch(
    mut: dict[str, tuple[_DefNode, ...] | None],
    src: dict[str, tuple[_DefNode, ...] | None],
    prefix: str,
    path: str,
    reading: _Reading,
    *,
    method: bool,
) -> str | None:
    """The first of the mutation's definitions in `mut` that matches none of the live definitions
    `src` holds for its name, as a clause for the refusal; ``None`` if there is none. The clause is
    the LAST live definition's reason, and the others' reasons are dropped; the tail
    :func:`_outer_clause` writes is worded for that.

    Only definitions `src` does not already hold are the mutation's. A name is skipped where `src`
    does not bind it, or where some live binding of it on either side is not a ``def`` or ``class``
    (an import, an assignment, ``C = deco(C)``, ``scan = lambda: 1``), so neither check compares a
    name the mutation rebinds that way. A class redefined over a class is
    compared member by member, its methods with :func:`_signature`'s ``method``.

    NOT COMPARED, at least: the members, annotated fields (a dataclass's constructor arguments),
    bases and class decorators a redefined class leaves out or changes, though a whole replacement
    that drops one breaks its callers.
    """
    for name, mentry in mut.items():
        sentry = src.get(name)
        if not mentry or not sentry:
            continue
        for m in mentry:
            if any(m is s for s in sentry):
                continue
            problems = [
                _node_mismatch(m, s, f"{prefix}{name}", path, reading, method=method)
                for s in sentry
            ]
            if all(problems):
                return problems[-1]
    return None


def _attr_stores(*trees: ast.Module) -> tuple[frozenset[str], bool]:
    """:attr:`_Reading.attr_stores` and :attr:`_Reading.any_setattr` for `trees`."""
    names: set[str] = set()
    calls = False
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.attr)
            elif isinstance(node, ast.Call):
                func = node.func
                called = (
                    func.id
                    if isinstance(func, ast.Name)
                    else func.attr
                    if isinstance(func, ast.Attribute)
                    else None
                )
                calls = calls or called in ("setattr", "delattr", "__setattr__", "__delattr__")
    return frozenset(names), calls


def _read_both(
    source: ast.Module, mutation: ast.Module, *, legacy_accessors: bool = False
) -> tuple[_Reading, tuple[_ScopeState, _ScopeState] | None]:
    """The :class:`_Reading` of `source` then `mutation` appended to it, with the two final module
    scopes, or ``None`` for them and an empty reading where the walk ran out of stack."""
    reading = _Reading(
        loop_bound=frozenset(
            name
            for tree in (source, mutation)
            for node in ast.walk(tree)
            if isinstance(node, ast.Global)
            for name in node.names
        ),
        legacy_accessors=legacy_accessors,
    )
    reading.attr_stores, reading.any_setattr = _attr_stores(source, mutation)
    try:
        live = _run_block(source.body, _ScopeState(), reading, generous=True)
        return reading, (live, _run_block(mutation.body, live, reading))
    except RecursionError:
        # Nesting deeper than the interpreter's stack (a long ``elif`` chain). The second check only
        # adds refusals, so it is skipped, and the first compares no decorators, since the walk
        # stopped before reading them all.
        return _Reading(), None


def _screen_mutation(a: Absence, cell_id: str, target: Path, findings: Findings) -> bool:
    """Refuse a mutation that would redden the observable for a reason other than the change it
    claims. ``False`` means refused, and a PROVE-ERROR has been recorded.

    Runs on the live-proof AND the static-screen path: a mutation whose signature does not match the
    symbol it shadows is a defective claim whether or not anyone executes it.

    TWO CHECKS, after the accessor refusal below, and the second only adds refusals. The first compares each module-level function the
    mutation defines with the target's last module-level function of that name (:func:`_toplevel`).
    The second reads both in order (:func:`_run_block`), the mutation continuing from where the
    target ends, since it is appended: it refuses a mutation definition, at module level or inside a
    redefined class, that matches none of the target's definitions still possibly live for its name.
    It compares nothing for a name the target may leave bound to something other than a ``def`` or
    ``class``, such as an import under ``try:`` with a fallback ``def`` (:func:`_scope_mismatch`).
    Before either, a mutation is refused where the second check's reading records one of its defs
    as decorated as an accessor of a binding it sees is not a property (:func:`_is_accessor`).
    Where that reading holds an accessor reached through another name, the second check runs again
    on a reading where such an accessor binds nothing (:attr:`_Reading.legacy_accessors`), and that
    refusal stands too, so this is a third pass that only adds refusals.

    A REFUSAL IS PROBLEM-ONLY: it appends a PROVE-ERROR and increments NO counter, which is why the
    accounting identity on :class:`Findings` still closes. That was a choice between three options and
    the other two are worse. Folding a refusal into ``static_screened`` would be a lie about kind:
    that counter says "this claim's evidence is a screen rather than a proof", and a refused claim
    carries no evidence at all -- inflating it would make the instrument report more coverage than it
    has, which is the exact overstatement this module keeps correcting. Giving refusals their own
    counter would be arbitrary: every one of the problem-only branches has an equal claim to one, and
    the reason none of them has one is that the PROBLEM is the record. So a refusal joins them.
    """
    if target.suffix != ".py":
        return True  # nothing to parse; the append is opaque text by design
    try:
        mutation = ast.parse(a.mutation)
    except SyntaxError:
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — the mutation is not valid Python, so applying it "
            f"breaks import of {a.mutation_path} rather than reintroducing anything. An observable "
            "that imports inside a test body reddens at exit 1 and would be counted as a proof"
        )
        return False
    try:
        source = ast.parse(target.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        # The TARGET does not parse. Not this claim's defect, and not something to refuse it over --
        # leave it to execution, where the baseline will already be red and fail closed.
        return True
    reading, walked = _read_both(source, mutation)
    broken = [
        node
        for node in ast.walk(mutation)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node in reading.not_accessors
    ]
    if broken:
        first = min(broken, key=lambda n: (n.lineno, n.col_offset))
        clause = _accessor_clause(first.name, reading.not_accessors[first])
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — the mutation {clause}. {clause.tail}"
        )
        return False
    mut_sigs, _ = _toplevel(mutation)
    src_sigs, _ = _toplevel(source)
    mismatch: str | None = None
    for name, margs in mut_sigs.items():
        real = src_sigs.get(name)
        if real is None:
            continue  # shadows no module-level function of that name; nothing to compare
        # No outer rule here: the target's last def of a name may not be its live binding, and the
        # second check, which knows, applies it.
        mdecs, sdecs = reading.pair(margs, real)
        mine = _signature(margs, mdecs)
        theirs = _signature(real, sdecs)
        if mine != theirs:
            mismatch = _signature_clause(name, a.mutation_path, mine, theirs)
            break
    if mismatch is None and walked is not None:
        mismatch = _scope_mismatch(
            walked[1].defs, walked[0].defs, "", a.mutation_path, reading, method=False
        )
    if mismatch is None and walked is not None and reading.accessors:
        # An accessor reached through another name replaces the binding it decorates and is
        # compared only by whether it binds a property, so the getter it replaced is not compared.
        # Read again with such an accessor binding nothing, as the screen read it before, and refuse
        # what that refuses, so this change passes nothing the earlier screen refused (BACKLOG
        # #5590). That compares the mutation with a def the accessor replaced, which may be dead,
        # and compares nothing where no def precedes the accessor, so a getter plain attribute
        # access cannot call still passes where the earlier screen passed it too: at least where
        # no live def of the name precedes the accessor, where the mutation's own accessor is the
        # uncallable one, and where the mutation matches the def the accessor replaced.
        legacy, legacy_walked = _read_both(source, mutation, legacy_accessors=True)
        if legacy_walked is not None:
            mismatch = _scope_mismatch(
                legacy_walked[1].defs,
                legacy_walked[0].defs,
                "",
                a.mutation_path,
                legacy,
                method=False,
            )
    if isinstance(mismatch, _OuterClause):
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — the mutation {mismatch}. {mismatch.tail}"
        )
        return False
    if mismatch is not None:
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — the mutation {mismatch}. "
            "As this screen reads the two sources, the definitions the clause compares differ: one "
            "is a class and the other a function, or a field the clause lists differs. Where that "
            "difference survives into what the name is bound to, code that inspects the name can "
            "see it, and for many such differences so can a call -- a TypeError, a coroutine, "
            "generator or other object where a value was expected, or, where the shape decorators "
            "differ, a different binding, such as results no longer cached -- so the observable "
            "may go red for that change and not for the reintroduction — a wrecking "
            "ball wearing the shape of a surgical proof. Copy the live signature and decorators; "
            "the mutation lives in a different repository from the symbol it shadows, so nothing "
            "else keeps the two in step"
        )
        return False
    return True


def _inventory(tree: Path) -> dict[str, int]:
    """Relative path -> size for every file in the scratch tree, and -1 for every directory,
    skipping ``__pycache__`` directories and the ``.pyc`` files in them.

    The pristine copy is reused across claims, so something has to notice if a pytest run WROTE into
    it -- residue from claim N would otherwise be attributed to claim N+1's mutation, and residue
    from a baseline run to the mutated run after it. Names and sizes are a stat-only sweep, roughly
    two orders of magnitude cheaper than the copy it replaces. Honest residual: it cannot see at
    least a same-length in-place rewrite, or a write to a ``.pyc`` file.
    """
    out: dict[str, int] = {}
    for p in tree.rglob("*"):
        if p.name == "__pycache__" or (p.suffix == ".pyc" and p.parent.name == "__pycache__"):
            continue
        rel = p.relative_to(tree).as_posix()
        if p.is_dir():
            out[rel + "/"] = -1
        elif p.is_file():
            out[rel] = p.stat().st_size
    return out


@dataclass
class _Scratch:
    """The one pristine copy of `root` a pass reuses, under `base`, with its :func:`_inventory`."""

    root: Path
    base: Path
    path: Path = field(init=False)
    inventory: dict[str, int] = field(init=False)
    generation: int = 0

    def __post_init__(self) -> None:
        self.build()

    def build(self) -> None:
        """Replace the copy with a fresh one, removing the one it replaces."""
        if self.generation:
            shutil.rmtree(self.path, ignore_errors=True)
        self.path = _copy_scratch(self.root, self.base / f"tree_{self.generation}")
        self.inventory = _inventory(self.path)
        self.generation += 1


def _drop_pycache(target: Path) -> None:
    """Remove the bytecode cache beside a restored file.

    Belt and braces. CPython invalidates a ``.pyc`` on either source mtime or size, and a restore
    changes both relative to the mutated run, so this should never be load-bearing -- but the cost of
    being wrong is a stale module silently serving a mutation that was already reverted, which is a
    false proof, and the fix is one directory removal.
    """
    shutil.rmtree(target.parent / "__pycache__", ignore_errors=True)


def _prove_one(
    a: Absence,
    cell_id: str,
    root: Path,
    tree: _Scratch,
    findings: Findings,
    baselines: dict[str, int],
    *,
    python: str,
    timeout: float,
) -> None:
    if not a.mutation_path:
        # Nothing to apply. Reported, not failed: opt-in per claim (a live proof spawns a subprocess).
        findings.skipped_absences += 1
        return
    if not _is_within_tree(a.mutation_path):
        # mutation_path is authored data. An absolute path or a `..` escape would let _apply_mutation
        # write outside the scratch copy (and the is_file probe below read outside `root`), defeating
        # the 'never touches root' guarantee. Refuse it rather than resolve it.
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — mutation_path {a.mutation_path!r} is not a "
            "repo-relative path inside the tree (it is absolute or contains '..'), so applying the "
            "mutation could escape the scratch copy"
        )
        return
    target_in_root = root / a.mutation_path
    if not target_in_root.is_file():
        findings.problems.append(
            f"{cell_id}: absence claim PROVE-ERROR — mutation_path {a.mutation_path!r} is not a file "
            "in the tree, so the mutation cannot be applied"
        )
        return

    if not _screen_mutation(a, cell_id, target_in_root, findings):
        return

    if a.observable:
        # Baselines are CACHED BY NODE ID. The baseline is a property of the pristine tree and the
        # node, and the tree is pristine by construction at this point -- re-running it per claim
        # re-measured a constant, at one pytest subprocess each. Two claims naming the same observable
        # now pay for one baseline.
        baseline = baselines.get(a.observable)
        if baseline is None:
            baseline = _run_node(tree.path, a.observable, python, timeout)
            baselines[a.observable] = baseline
            if baseline == 0 and _inventory(tree.path) != tree.inventory:
                # The mutated run would otherwise run on a tree the baseline did not measure, so a
                # red there could be the baseline's residue, as with an observable that fails once
                # a file it wrote exists (BACKLOG #5590). The baseline measured a pristine copy, so
                # it stands for the fresh one, and so do the other cached baselines.
                tree.build()
                findings.advise(
                    "scratch",
                    f"{cell_id}: the baseline run of observable {a.observable!r} wrote into the "
                    "scratch tree, so the tree was rebuilt before the mutated run. An observable "
                    "that writes into the tree it is measuring is worth a look",
                )
        if baseline != 0:
            # An already-red or uncollectable observable cannot attribute its red to the mutation.
            findings.problems.append(
                f"{cell_id}: absence claim PROVE-ERROR — observable {a.observable!r} is not green on "
                f"the pristine tree (pytest exit {baseline}); a red or uncollectable baseline cannot "
                "be attributed to the mutation"
            )
            return
        # SAVE / APPLY / RUN / RESTORE against ONE pristine copy, rather than a fresh copytree per
        # claim (measured at roughly 1.2s a copy). `finally` so a crash in the run cannot leave the
        # shared tree mutated -- that would silently poison every later claim, which is the hazard the
        # per-claim copy was buying protection from and the reason the restore is verified below.
        target_in_scratch = tree.path / a.mutation_path
        original = target_in_scratch.read_bytes()
        try:
            _apply_mutation(tree.path, a.mutation_path, a.mutation)
            mutated = _run_node(tree.path, a.observable, python, timeout)
        finally:
            target_in_scratch.write_bytes(original)
            _drop_pycache(target_in_scratch)
        if target_in_scratch.read_bytes() != original:
            # Asserted, not assumed. A restore that silently did not happen turns every subsequent
            # claim's result into a fact about the previous claim's mutation.
            findings.problems.append(
                f"{cell_id}: absence claim PROVE-ERROR — the scratch copy of {a.mutation_path} did "
                "not restore after the mutated run, so no later claim in this pass is attributable"
            )
            return
        if mutated == 1:
            findings.proved_absences += 1  # live proof: the control bit
        elif mutated == 0:
            findings.problems.append(
                f"{cell_id}: absence claim UNPROVEN — applying the mutation to {a.mutation_path} left "
                f"observable {a.observable!r} green (pytest exit 0); the mutation changes nothing the "
                "control catches, so this claim is syntax without behaviour"
            )
        else:
            # exit 2/3/4/5/...: collection or usage error. NEVER a proof — a typo'd node or a mutation
            # that merely breaks import must not masquerade as the control biting.
            findings.problems.append(
                f"{cell_id}: absence claim PROVE-ERROR — mutated run of {a.observable!r} errored "
                f"(pytest exit {mutated}) rather than failing; a collection or usage error must not "
                "count as the control biting"
            )
        return

    # Static backstop: mutation_path but no observable. A screen, not a proof (see Absence docstring).
    findings.static_screened += 1
    if re.search(r"\braise\b", a.mutation) and _landing_swallows(
        target_in_root.read_text(encoding="utf-8", errors="replace")
    ):
        findings.problems.append(
            f"{cell_id}: absence claim SUSPECT (static heuristic) — its reintroduction raises into "
            f"{a.mutation_path}, which has a try/except that swallows (bare or Exception, log-only "
            "body), so a live raise there may be caught and prove nothing. Supply an `observable` to "
            "prove it by execution"
        )


def prove_absences(
    cells: list[Cell],
    root: Path,
    *,
    python: str = sys.executable,
    timeout: float = 120.0,
) -> Findings:
    """Prove each absence claim BITES: apply its mutation to a scratch copy and require its observable
    to go red. Fails closed on anything that is not an honest baseline-green / mutated-fail pair.

    This is separate from :func:`verify` and opt-in (``--prove-absences``) because it spawns a pytest
    subprocess per provable claim. It never touches `root`.
    """
    findings = Findings()
    resolved_root = root.resolve()
    #: Baseline exit code per observable node id. See the caching note in :func:`_prove_one`.
    baselines: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="asvs_prove_") as td_base:
        base = Path(td_base)
        # ONE pristine copy for the whole pass. It was one per claim, which re-copied the entire tree
        # to apply a few lines and then threw it away -- at 1.2s a copy that is pure overhead
        # proportional to adoption, and adoption is the thing this mode exists to grow.
        scratch = _Scratch(resolved_root, base)
        for c in cells:
            for a in c.absence:
                # The POPULATION, recorded before any outcome branch, so it is right whichever branch
                # this claim takes. Without it the outcome counters float free of what was scanned.
                findings.checked_absences += 1
                _prove_one(
                    a,
                    c.id,
                    resolved_root,
                    scratch,
                    findings,
                    baselines,
                    python=python,
                    timeout=timeout,
                )
                # Reusing one tree is only sound while the tree stays pristine. A test that writes
                # into it leaves residue that the NEXT claim's mutated run would be blamed for, so the
                # reuse is CHECKED rather than assumed: on any change beyond the file just restored,
                # rebuild and say so. Cached baselines are dropped with it -- they were measured
                # against a tree that no longer exists.
                if _inventory(scratch.path) != scratch.inventory:
                    scratch.build()
                    baselines.clear()
                    # NOT an anchor fact at all. Counted apart because it used to land in the
                    # numerator of a sentence about anchors, under --prove-absences.
                    findings.advise(
                        "scratch",
                        f"{c.id}: the scratch tree was written to during this claim's run, so it was "
                        "rebuilt and cached baselines were dropped. The claim's own result stands; "
                        "an observable that writes into the tree it is measuring is worth a look",
                    )
    return findings


def _sort_key(cell_id: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in cell_id.split("."))
    except ValueError:  # a malformed id sorts last rather than crashing the report
        return (9_999,)


def load_meta(path: Path) -> dict[str, str]:
    """The ``[scorecard]`` table: version pin, corpus digest, and the assessment anchor commit."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return {k: str(v) for k, v in data.get("scorecard", {}).items()}


def check_pinning(scorecard: Path, corpus: Path) -> list[str]:
    """The scorecard must declare which ASVS version it scores, and pin the corpus by digest.

    **ASVS requirement IDs are not stable across versions** — bare ``1.2.5`` is *Architecture* in
    4.0.3 and *Encoding and Sanitization* in 5.0.0 — and OWASP's referencing guidance prefers
    ``v<version>-<chapter>.<section>.<requirement>``. A document-level version field satisfies that
    pinning, so a scorecard keyed on bare ids cannot silently re-point when ASVS updates.
    """
    problems: list[str] = []
    data = tomllib.loads(scorecard.read_text(encoding="utf-8"))
    meta = data.get("scorecard", {})

    if not str(meta.get("asvs_version", "")).strip():
        problems.append(
            "pinning: [scorecard].asvs_version is missing — bare requirement ids re-point across "
            "ASVS versions, so the scorecard must say which version its ids mean"
        )
    anchor = str(meta.get("anchor_commit", "")).strip()
    # actions/checkout resolves `ref:` as a BRANCH OR TAG name unless it is a full 40-char hash, so an
    # abbreviated anchor fails with "A branch or tag with the name ... could not be found" -- a gate
    # failing for a reason with nothing to do with what it measures. Caught in CI twice; refused here.
    if anchor and not re.fullmatch(r"[0-9a-f]{40}", anchor):
        problems.append(
            f"pinning: [scorecard].anchor_commit {anchor!r} must be a FULL 40-character SHA -- an "
            "abbreviated hash is not resolvable by actions/checkout, which treats a short ref as a "
            "branch or tag name"
        )

    declared = str(meta.get("corpus_sha256", "")).strip()
    actual = corpus_digest(corpus)
    if not declared:
        problems.append(
            f"pinning: [scorecard].corpus_sha256 is missing — the corpus digest is {actual}"
        )
    elif declared != actual:
        problems.append(
            f"pinning: corpus digest mismatch — declared {declared[:16]}…, actual {actual[:16]}…. "
            "The ASVS corpus changed underneath the scorecard; re-verify before trusting any verdict"
        )
    return problems


def check_root(scorecard: Path, root: Path) -> None:
    """Refuse a ``root`` that cannot be the engine tree: not a directory, or one holding the record.

    Shared by :func:`verify` and the ``--prove-absences`` entry point, which skipped both checks
    and so could prove claims against a missing tree or the vault's own stale engine copy and
    report success (BACKLOG #5461). See :func:`verify` for why containment, not "same repository".
    """
    if not root.is_dir():
        raise ScorecardError(
            f"--root {root} is not a directory, so there is no engine tree to measure. Pass the "
            "engine checkout"
        )
    if scorecard.resolve().is_relative_to(root.resolve()):
        raise ScorecardError(
            f"--root {root} CONTAINS the scorecard {scorecard}, so the evidence anchors would be "
            "resolved against the tree that holds the record instead of the engine. That produces a "
            "self-consistent, wrong answer. Pass the engine checkout as the root."
        )


def verify(scorecard: Path, corpus: Path, root: Path) -> Findings:
    # THE ROOT IS PART OF THE MEASUREMENT, so the refusal lives here rather than in `main`, where only
    # the CLI would get it. A scorecard sitting INSIDE the tree being checked means the anchors are
    # resolved against the repository that stores the record instead of the engine — a self-consistent
    # answer about the wrong tree, which is the hardest kind to notice.
    #
    # Measured 2026-08-18 from the vault, which carries its own tracked copy of `messagefoundry/`:
    # the engine root gave 183 stale / 0 fatal, the vault root gave 1273 stale / 269 fatal. Neither
    # printed which tree it read.
    #
    # DELIBERATELY containment, NOT "same repository". The vault's own CI runs from the vault root
    # with `--root engine` and `--scorecard docs/security/asvs-scorecard.toml`; those share a
    # workspace, so a same-repo test would refuse the sanctioned run and the gate would fail closed
    # forever on its own correct invocation. `vault/engine` does not CONTAIN
    # `vault/docs/security/asvs-scorecard.toml`, so containment passes it and still catches the
    # default-to-cwd case. A root that is not a directory is refused by the same check: every anchor
    # would read as GONE, a red about the record when the fault is the invocation (BACKLOG #5461).
    check_root(scorecard, root)
    findings = Findings()
    cells = load_scorecard(scorecard)
    findings.problems.extend(check_pinning(scorecard, corpus))
    findings.problems.extend(check_completeness(cells, load_corpus(corpus)))
    check_reviewers(cells, findings, load_reviewer_exceptions(scorecard))
    check_anchors(cells, root, findings)
    check_absences(cells, root, findings)
    return findings


def _headline_caveat(unexamined: int) -> list[str]:
    """The "why there is no headline score" blockquote, in the version that is TRUE right now.

    This used to be one unconditional string, and it outlived its own premise. It said *"a count that
    folds in cells not yet re-verified"* and *"until the baseline sweep completes"* — both load-bearing
    on there BEING unverified cells. The sweep completed (345/345, 0 unverified) and the paragraph kept
    printing, so the document disclaimed its own numbers on a ground that measurement had already
    retired. A caveat resting on a false premise is the defect ASSESSMENT-METHOD warns about, and it is
    worse than a missing caveat: a reader who checks the premise and finds it false discards the whole
    warning, including the half that is still true.

    So it forks. The debt branch is the original, unchanged. The complete branch keeps the part that
    does NOT depend on re-verification debt — a count over heterogeneous requirements is not a security
    measure, and a movement in it has several causes of which only one is improvement (§2.2) — and adds
    the denominator, because a reader who is going to compute a percentage anyway should compute the
    same one twice rather than invent it.
    """
    if unexamined:
        return [
            "> **There is deliberately no headline score here.** A count that folds in cells not yet",
            "> re-verified is an average over verdicts reached from a paraphrase, not a measurement. Those",
            "> cells were graded by the earlier lineage — against the requirement verb as restated in our",
            "> own scorecards, because the ASVS 5.0.0 text was not held until 2026-07-31. That is",
            "> re-verification debt, not unassessed surface.",
            "> Until the baseline sweep completes, the honest number is the one above:",
            "> how much of the survey is done. Verdict counts below cover **examined cells only** unless",
            "> stated otherwise.",
        ]
    return [
        "> **The baseline sweep is COMPLETE — every verdict below was reached against the pinned",
        "> requirement text, not a paraphrase.** The re-verification debt this section used to warn",
        "> about is discharged, so the counts are a measurement and the table is the record.",
        "> **There is still deliberately no single headline score**, for a reason that does not expire:",
        "> a count over requirements that differ wildly in scope and cost is not a security measure, and",
        "> a movement in it has several possible causes of which only one is improvement — a cell can",
        "> move because scope was re-declared, because an earlier reading was corrected, or because the",
        "> pinned corpus changed, all with zero lines of engine code touched (see ASSESSMENT-METHOD",
        "> §2.2 before quoting any delta as progress).",
        "> If you are going to normalise anyway, normalise once and say which: **N/A cells are out of the",
        "> declared scope with a written rationale**, so the applicable denominator is the total minus",
        "> N/A, and `needs-review` carries no verdict and belongs in neither numerator.",
    ]


#: How each verdict state renders in the current-state table: the *State* cell, the emphasis wrapped
#: around its count, and the *Meaning* cell. Keyed by verdict and consumed by walking
#: :data:`VERDICT_ORDER`, so the table's rows and the total below them are read off ONE enumeration.
#: The six rows used to be six hand-written f-strings above a hand-written Total, which is the same
#: shape as the gate summary line BACKLOG #1012 was filed against — six statements of a distribution
#: with nothing relating them to each other or to the population.
_VERDICT_ROW: Final[dict[str, tuple[str, str, str]]] = {
    "pass": ("Pass", "", "verb satisfied by a shipped default or a refusing gate"),
    "partial": (
        "Partial",
        "",
        "control exists but ships off, warns, or covers part of the surface",
    ),
    "fail": ("Fail", "", "no implementing control in any configuration"),
    "na": ("N/A", "", "does not apply on the declared scope, with a written rationale"),
    "needs-review": (
        "Needs review",
        "",
        "examined; verdict contested or blocked on a decision",
    ),
    "unverified": (
        "**Unverified**",
        "**",
        "**not re-verified against the requirement text — not a Pass**",
    ),
}


def _verdict_rows(parts: list[tuple[str, int]]) -> list[str]:
    """The table body for :func:`render_current`, one row per verdict state, no exceptions.

    A state with no entry in :data:`_VERDICT_ROW` REFUSES rather than being skipped. Skipping is what
    the old hand-written block did implicitly, and a table whose rows silently stop summing to its own
    Total is the defect this whole path exists to make impossible.
    """
    rows: list[str] = []
    for verdict, n in parts:
        row = _VERDICT_ROW.get(verdict)
        if row is None:
            raise ScorecardError(
                f"verdict {verdict!r} is declared in VERDICT_ORDER but has no row in _VERDICT_ROW, "
                "so the rendered table would omit it while its cells still counted toward the "
                "Total. Add the row rather than letting the state render nowhere."
            )
        label, emphasis, meaning = row
        rows.append(f"| {label} | {emphasis}{n}{emphasis} | {meaning} |")
    return rows


@dataclass(frozen=True)
class BaseSpread:
    """How many distinct engine trees the record's verdicts were actually read against.

    **The line this replaces named ONE commit and implied the record sat on it.** The rendered entry
    point led with ``**Anchor commit:** <sha>`` in bold, which reads as *the* base of the assessment.
    Measured 2026-08-18 against the live record: 345 cells carry **24 distinct** ``verified_at`` SHAs,
    the widest 501 commits behind engine ``origin/main`` and the narrowest 6, and **exactly 2 of 345
    sit at ``anchor_commit`` itself**. So the bolded ref described 0.6% of the record.

    That is not a formatting complaint. A reader who takes the anchor commit as the base will date the
    whole record by it, and be wrong in both directions at once -- too new for the 74-cell cohort 424
    commits back, too old for the cells verified last week.

    ``anchor_commit`` is not thereby useless and is still rendered: it is where the EVIDENCE was last
    re-read, which is a real and different fact from where each VERDICT was decided. What changes is
    that it stops being presented as the record's single base.

    ``behind`` is empty when distance could not be measured -- no engine tree, no git, or a ref that
    does not resolve there. Empty means NOT MEASURED and is rendered as such, never as zero: a
    silently-omitted distance would restore the same one-number impression this exists to remove.
    """

    #: Distinct non-empty ``verified_at`` values across all cells.
    refs: int
    #: Cells carrying a ``verified_at`` at all.
    with_ref: int
    #: Cells carrying none. Their verdict has no recorded base, which is a different gap from a stale one.
    without_ref: int
    #: Cells whose ``verified_at`` equals ``anchor_commit``.
    at_anchor: int
    #: Total cells, so every figure above is readable against its denominator without leaving the line.
    total: int
    #: ``ref -> commits behind the root's HEAD``. EMPTY means not measured, never zero.
    behind: dict[str, int] = field(default_factory=dict)


def base_spread(cells: list[Cell], anchor_sha: str) -> BaseSpread:
    """The :class:`BaseSpread` derivable from the record alone — no git, no engine tree, no network.

    Split from the distance measurement on purpose: this half is pure and total, so it renders
    identically in a unit test and in CI, and the half that can fail to measure is the half that is
    allowed to be absent.
    """
    refs = {c.verified_at for c in cells if c.verified_at}
    with_ref = sum(1 for c in cells if c.verified_at)
    return BaseSpread(
        refs=len(refs),
        with_ref=with_ref,
        without_ref=len(cells) - with_ref,
        # Compared on the recorded prefix, because `verified_at` is normalised to 40 characters by
        # the vault's `asvs-verified-at.py` while `anchor_commit` is written short. Comparing the raw
        # strings would report 0 at-anchor cells forever, and 0 is exactly the answer this figure is
        # meant to make surprising -- it would look like a finding rather than a units error.
        at_anchor=sum(
            1
            for c in cells
            if c.verified_at
            and anchor_sha
            and (c.verified_at.startswith(anchor_sha) or anchor_sha.startswith(c.verified_at))
        ),
        total=len(cells),
    )


def ref_distances(root: Path, refs: set[str]) -> dict[str, int]:
    """``ref -> commits between it and the root's HEAD``, skipping every ref that does not resolve.

    Read-only and best-effort by design. A ref that does not resolve in this checkout is OMITTED
    rather than recorded as 0 — see :class:`BaseSpread`, where absent means not measured.
    """
    out: dict[str, int] = {}
    for ref in refs:
        n = _git(root, "rev-list", "--count", f"{ref}..HEAD")
        if n is not None and n.isdigit():
            out[ref] = int(n)
    return out


def _base_line(anchor_sha: str, spread: BaseSpread | None) -> str:
    """The header line naming what the record's verdicts were decided against.

    Falls back to the old single-commit form when no spread is supplied, so a caller that has only the
    cells still renders something true rather than something absent.
    """
    method = "**Method:** `docs/ASVS-ASSESSMENT-METHOD.md`"
    if spread is None:
        return f"**Anchor commit:** `{anchor_sha}` · {method}"
    bits = [
        f"**Verdict bases:** {spread.refs} distinct engine tree(s) across "
        f"{spread.with_ref} of {spread.total} cell(s)"
    ]
    # NO COMMIT DISTANCE IN THE RENDERED LINE, and leaving it out is the correction rather than an
    # omission. The first version printed "spanning N to M commit(s) behind the checked tree", where
    # the checked tree is engine `main` -- which MOVES. Measured against one real `verified_at`:
    #
    #     distance to origin/main      459
    #     distance to origin/main~1    458
    #     distance to origin/main~2    457
    #
    # So EVERY engine commit changes this line, and this line is COMMITTED. The render-drift gate
    # would then be red on every unrelated engine merge -- a gate whose resting state is red, which is
    # the exact antipattern filed as BACKLOG #1765 the same day, reintroduced by its own author.
    #
    # A committed artifact may only carry facts derived from the RECORD, which change when the record
    # changes. The distance is genuinely useful and is not discarded: it prints to stderr in the verify
    # summary, where it is read by a human and committed by nobody.
    if spread.without_ref:
        bits.append(f"{spread.without_ref} cell(s) record no base at all")
    # The anchor stays, demoted to what it actually is: where the EVIDENCE was last re-read, with the
    # share of the record that sits there stated so it cannot be read as the record's base.
    bits.append(
        f"evidence last re-anchored at `{anchor_sha}`, where {spread.at_anchor} of "
        f"{spread.total} cell(s) sit"
    )
    return " · ".join(bits) + f" · {method}"


#: A markdown code span: a backtick run, then the next run of EXACTLY the same length. An
#: unmatched run opens nothing, so its text is escaped like any other.
_CODE_SPAN: Final[re.Pattern[str]] = re.compile(r"(?<!`)(`+)(?!`).+?(?<!`)\1(?!`)")


def _md_escape_prose(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _md_cell(text: str, limit: int | None = None) -> str:
    """``text`` cut to ``limit`` characters, or never cut, and made safe inside one table cell.

    Whitespace runs, newlines included, collapse to one space and a pipe is escaped; either one
    left raw splits the row. Outside a code span backslashes are doubled first, so a regex
    residual's own ``\\|`` cannot swallow the escape, and it prints as written. The cut comes
    first, so it can never land inside an escape.

    **Inside a code span a backslash is kept as written** (BACKLOG #2210): markdown shows it
    literally there, so doubling it printed two. A pipe still needs its escape, because GFM splits
    the row before it parses the span. GFM reads ANY backslash right before a pipe as that escape
    and drops only that one, whatever precedes it, so a span's own backslashes need no padding.

    **This stays separate from** ``messagefoundry.terminal_text.escape_for_markdown_cell``,
    the rule the verify and acceptance reports share (BACKLOG #2897). That rule is for a peer's
    text, so it turns every backtick into a reference. This one renders the record's own prose,
    which keeps its code spans, and it cuts to a limit. It also runs with the standard library
    alone, beside a vault checkout with no engine installed.
    """
    flat = " ".join(text.split())
    if limit is not None and len(flat) > limit:
        flat = flat[:limit].rstrip() + "..."
    out: list[str] = []
    pos = 0
    for span in _CODE_SPAN.finditer(flat):
        out.append(_md_escape_prose(flat[pos : span.start()]))
        out.append(span.group(0).replace("|", "\\|"))
        pos = span.end()
    out.append(_md_escape_prose(flat[pos:]))
    return "".join(out)


def _reviewer_cell(cell: Cell) -> str:
    """The Reviewer column: the structured value, or the :attr:`Cell.reviewer_state` without one.

    A structured value prints as ``reviewer, ref, date`` (BACKLOG #2168). Absent or blank reads
    ``unrecorded``, never "unreviewed": the record cannot say whether a review happened.
    """
    value = cell.reviewed_by
    if isinstance(value, ReviewedBy):
        return _md_cell(value.short(), 80)
    return "unrecorded" if cell.reviewer_state == "absent" else "unrecorded (blank)"


def render_current(cells: list[Cell], *, anchor_sha: str, spread: BaseSpread | None = None) -> str:
    """The generated entry point — survey progress FIRST, verdict counts second.

    **Phase 0 of the fix (ADR 0156 / ASSESSMENT-METHOD §4).** A headline count computed over cells
    that were never re-verified against the requirement text is not a measurement; it is an average
    over verdicts reached from a paraphrase, and publishing it is what made every subsequent
    re-verification read as a *reversal* rather than as *progress*. On 2026-08-01, 76% of that day's
    verdict changes were cells whose verdict had never been checked against the pinned text.

    So this leads with how much of the survey is done, and reports `unverified` separately from
    `pass` — which is also what ASVS asks for: a summary of **every requirement checked**, not
    exceptions only.
    """
    parts, total = verdict_breakdown(cells)
    # EXAMINED, not DECIDED: a `needs-review` cell was read and then parked, so it is survey progress
    # even though it carries no verdict. Counting it as unread made this line contradict the table
    # below it (see EXAMINED_VERDICTS).
    examined = [c for c in cells if c.verdict in EXAMINED_VERDICTS and c.last_verified]
    unexamined = total - len(examined)
    pct = (100.0 * len(examined) / total) if total else 0.0
    inherited = sum(1 for c in cells if c.verdict in DECIDED_VERDICTS and not c.last_verified)

    lines = [
        "<!-- GENERATED by scripts/asvs/scorecard.py — do not edit. Edit asvs-scorecard.toml. -->",
        "",
        "# ASVS 5.0 L3 — current state",
        "",
        _base_line(anchor_sha, spread),
        "",
        "## Survey progress",
        "",
        f"**{len(examined)} of {total} requirements have been verified against the pinned ASVS "
        f"requirement text ({pct:.1f}%).** {unexamined} carry a verdict that has not been re-verified "
        "against it.",
        "",
        *_headline_caveat(unexamined),
        "",
        "| State | Count | Meaning |",
        "|---|---:|---|",
        *_verdict_rows(parts),
        f"| **Total** | **{total}** | |",
        "",
    ]
    if inherited:
        lines += [
            f"WARNING: **{inherited} cell(s) carry a decided verdict with no `last_verified` date** — "
            "inherited from an earlier assessment and never re-verified against the requirement text. "
            "Treat as not-yet-re-verified.",
            "",
        ]
    lines += [
        "## Open cells",
        "",
        "| Cell | L | Verdict | Last verified | Reviewer | Residual |",
        "|---|---|---|---|---|---|",
    ]
    open_states = {"partial", "fail", "needs-review"}
    for c in sorted((c for c in cells if c.verdict in open_states), key=lambda c: _sort_key(c.id)):
        seen = _md_cell(c.last_verified) or "—"
        lines.append(
            f"| {c.id} | L{c.level} | **{c.verdict}** | {seen} | {_reviewer_cell(c)} "
            f"| {_md_cell(c.residual, 150)} |"
        )

    # Closed cells render even though they are not "open", and the reason is a defect this renderer
    # caused. 11.7.1 was closed by owner decision while it was a `fail`, so its STOP text surfaced
    # here — then the same ruling moved it to `na`, it dropped out of `open_states`, and the record's
    # rendered face went silent about the one cell that had just been the subject of a ruling. A
    # closure that is visible only while the verdict happens to be open is not a closure.
    closed = sorted((c for c in cells if c.decision_closed), key=lambda c: _sort_key(c.id))
    if closed:
        lines += [
            "",
            "## Closed by owner decision — do not re-score",
            "",
            "These cells are **excluded from surveys, sweeps and rescores**, whatever a pass's own",
            "instructions say. Re-scoring one needs an explicit owner instruction; the loader refuses",
            "a closed cell whose verdict has moved off its pin, so this is enforced, not advisory.",
            "",
            "| Cell | L | Verdict | Closed | By |",
            "|---|---|---|---|---|",
        ]
        for c in closed:
            # Escaped, never cut: the attribution is what this table exists to show. A blank one
            # stays blank, as it always printed, rather than crediting an owner nobody named.
            when = _md_cell(c.decision_closed_on) or "—"
            who = _md_cell(c.decision_closed_by) if c.decision_closed_by else "owner"
            lines.append(f"| {c.id} | L{c.level} | **{c.verdict}** | {when} | {who} |")
    return chr(10).join(lines) + chr(10)


# --- provenance: every answer carries the refs it was measured at ---------------------------------
#
# A count is a fact about a (file x ref) PAIR. Drop the ref and two readings taken from different
# places print identically — which is exactly how this programme produced three wrong-base errors in
# one working thread on 2026-08-08/09: one in an adjudication, one in the correction of that
# adjudication, and one in a DAG-ancestry check that cannot answer "did this land" under squash-merge.
# Each cost a full re-measurement cycle. A query tool without ref stamping would INDUSTRIALISE that
# failure, because cheap answers get quoted more, not less.
#
# THE REQUIREMENT IS NOT FRESHNESS. IT IS THAT THE FRESHNESS CLAIM IS NEVER SILENT. Those come apart,
# and separating them dissolves the problem with zero network: the error that motivated this was not
# reading a stale ref, it was reading a stale ref while the output said nothing about it.

#: Seconds any single git probe may take before it is abandoned. `--status` is meant to be run in a
#: loop; a probe that can hang is a probe that gets removed.
_GIT_TIMEOUT: Final[float] = 5.0


@dataclass(frozen=True)
class RepoStamp:
    """Where a tree actually is, and how much it knows about where it should be.

    Every field is ALWAYS POPULATED. Degradation is a loud labelled value in the field, never an
    omitted field — an absent qualifier is what produced all three wrong-base errors, where the number
    was right and the ref was unnamed.
    """

    #: Short commit, or ``NO-GIT`` when the path is not inside a work tree.
    sha: str
    #: Whole-tree dirty. A measurement taken against uncommitted changes is not reproducible and must
    #: not look like one that is. ``None`` when ``git status`` failed or timed out: UNKNOWN, rendered
    #: as such, never folded into clean (BACKLOG #5458).
    dirty: bool | None
    #: ``CURRENT`` | ``BEHIND <n>`` | ``AHEAD <n>`` | ``DIVERGED`` | ``NO-UPSTREAM`` | ``NO-GIT`` |
    #: ``UNRESOLVED``. The last two are extensions and they exist BECAUSE of the never-silent rule:
    #: calling a non-repo ``NO-UPSTREAM`` would be a false statement (it implies a repo), and calling a
    #: comparison that git refused ``CURRENT`` would be the exact silence this field exists to break.
    freshness: str
    #: The ref the freshness was measured AGAINST, or ``none``. Named because "BEHIND 37" is not a
    #: claim until you know behind WHAT: on a feature branch the branch's own upstream and the
    #: canonical line are different questions with different answers.
    upstream: str
    #: Humanised age of ``FETCH_HEAD``, or ``NEVER-FETCHED``. NOT decoration: ``BEHIND 0`` from a
    #: six-hour-old fetch and ``BEHIND 0`` from a one-minute-old fetch are different claims and must
    #: not print identically.
    remote_knowledge: str

    def ref(self) -> str:
        if self.dirty is None:
            return f"{self.sha}+status-unknown"
        return f"{self.sha}+dirty" if self.dirty else self.sha


def _git(repo: Path, *args: str) -> str | None:
    """One read-only git probe. ``None`` on any failure — missing git, not a repo, non-zero, timeout.

    NEVER runs a command that writes. There is deliberately no ``--fetch`` mode in this module: a
    fetch mutates remote-tracking refs, which a query tool run in a loop has no business doing, and on
    this machine the vault remote is intermittently unauthenticated, so a network dependency here
    would fire constantly and the tool would be bypassed inside a day. A bypassed tool is worse than
    none, because its absence gets read as nobody needing it. Refreshing is ``git fetch``, by hand,
    which is a different act performed on purpose.
    """
    # UTF-8, not the locale's code page: git prints paths as UTF-8, and cp1252 decoding garbled a
    # non-ASCII git dir so FETCH_HEAD was never found (BACKLOG #5458). `replace` keeps a stray byte
    # from raising out of a probe that promises None on failure.
    try:
        proc = subprocess.run(  # nosec B603 B607 - fixed argv, no shell; every subcommand is read-only
            ["git", "-C", str(repo), *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=_GIT_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def _humanise_age(seconds: float) -> str:
    if seconds < 90:
        return f"{int(seconds)}s"
    if seconds < 90 * 60:
        return f"{int(seconds / 60)}m"
    if seconds < 48 * 3600:
        return f"{int(seconds / 3600)}h"
    return f"{int(seconds / 86400)}d"


def _remote_knowledge(repo: Path, now: float) -> str:
    """How old the last-fetched remote knowledge is, from the mtime of ``FETCH_HEAD``. No network.

    ``FETCH_HEAD`` can live in either the per-worktree git dir or the common one depending on git
    version and who last fetched, so both are probed and the NEWEST is reported. Reporting the older
    of the two would overstate staleness; reporting only one would miss a fetch entirely, and a missed
    fetch reads as ``NEVER-FETCHED``, which is the loudest possible wrong answer.
    """
    newest: float | None = None
    for which in ("--git-dir", "--git-common-dir"):
        # `--path-format` is git 2.31+. Falling back to the relative form matters more than it looks:
        # without it an older git would yield no path, `NEVER-FETCHED`, and a confidently wrong
        # "nobody has ever fetched here" — the loudest possible wrong answer from this field.
        out = _git(repo, "rev-parse", "--path-format=absolute", which) or _git(
            repo, "rev-parse", which
        )
        if not out:
            continue
        try:
            mtime = (repo / out / "FETCH_HEAD").stat().st_mtime
        except OSError:
            continue
        newest = mtime if newest is None else max(newest, mtime)
    if newest is None:
        return "NEVER-FETCHED"
    return _humanise_age(max(0.0, now - newest))


def _freshness(repo: Path) -> tuple[str, str]:
    """``(freshness, upstream)`` for a work tree, using ZERO network.

    ``git rev-list --left-right --count HEAD...<upstream>`` counts against the LAST-FETCHED
    remote-tracking ref, which is a purely local object. Measured against the vault checkout whose
    stale ref caused the original error in this programme: ``BEHIND 37``, remote knowledge 23 minutes
    old. That pair would have stopped the error dead, with no network call.

    The upstream is the branch's own ``@{upstream}`` when it has one, and ``origin/main`` otherwise —
    and WHICHEVER was used is returned, because on a feature branch those are different questions.
    """
    upstream = _git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
    if not upstream:
        upstream = "origin/main" if _git(repo, "rev-parse", "--verify", "origin/main") else ""
    if not upstream:
        return "NO-UPSTREAM", "none"
    counts = _git(repo, "rev-list", "--left-right", "--count", f"HEAD...{upstream}")
    parts = counts.split() if counts else []
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        # The ref name exists but git would not compare against it (a pruned or corrupt
        # remote-tracking ref). Labelled, never quietly rendered as CURRENT.
        return "UNRESOLVED", upstream
    ahead, behind = int(parts[0]), int(parts[1])
    if ahead and behind:
        return "DIVERGED", upstream
    if behind:
        return f"BEHIND {behind}", upstream
    if ahead:
        return f"AHEAD {ahead}", upstream
    return "CURRENT", upstream


def repo_stamp(path: Path, *, now: float | None = None) -> RepoStamp:
    """Stamp the work tree containing `path`. Pure read: no fetch, no write, no network."""
    # Resolved once, so every probe and the FETCH_HEAD join carry the same absolute path. A relative
    # path already resolved against the same working directory in both git and Python, so this is
    # hygiene against a later change of directory, not a fix of a measured fault.
    resolved = path.resolve()
    repo = resolved if resolved.is_dir() else resolved.parent
    sha = _git(repo, "rev-parse", "--short", "HEAD")
    if sha is None:
        # Not a work tree at all. NOT reported as NO-UPSTREAM: that would imply a repo exists and is
        # simply untracked, which is a different and false statement.
        return RepoStamp("NO-GIT", False, "NO-GIT", "none", "NEVER-FETCHED")
    porcelain = _git(repo, "status", "--porcelain")
    freshness, upstream = _freshness(repo)
    return RepoStamp(
        sha=sha,
        # A failed or timed-out status is None, and `bool(None)` stamped the tree CLEAN: the one
        # answer the flag exists to withhold when nobody knows it (BACKLOG #5458).
        dirty=None if porcelain is None else bool(porcelain),
        freshness=freshness,
        upstream=upstream,
        remote_knowledge=_remote_knowledge(repo, time.time() if now is None else now),
    )


def provenance_lines(scorecard: Path, root: Path, *, now: float | None = None) -> list[str]:
    """The non-suppressible provenance header. Every query answer carries the refs it was measured at.

    **One deviation from the spec's literal shape, and it is deliberate — do not "fix" it back.** The
    spec draws ONE ``freshness`` and ONE ``remote-knowledge`` under a line naming TWO repositories.
    The scorecard and the engine are separate checkouts (the vault's own CI checks out the engine into
    a subdirectory and runs with ``--root engine``), and a single freshness field covering both would
    itself be an unnamed qualifier — the reader could not tell which repo it described. That is the
    precise defect the field exists to prevent, so the group is emitted PER REPO and labelled. No
    mandated field is renamed, dropped, or given a value outside its stated set.

    ``upstream=`` is likewise additive: "BEHIND 37" is not a claim until you know behind what.
    """
    return provenance_from(
        repo_stamp(scorecard, now=now), repo_stamp(root, now=now), label="asvs-status"
    )


def provenance_from(sc: RepoStamp, en: RepoStamp, *, label: str) -> list[str]:
    """:func:`provenance_lines` with the stamps already taken, and a caller-chosen label.

    Split out so VERIFY mode can emit the same header without paying for a second pair of stamps —
    each :func:`repo_stamp` shells out to git up to seven times, and the verify path already needs
    both stamps for the stale-anchor sentence. One pair, two consumers.

    ``label`` exists because the header names the mode that produced it. A verify run printing
    ``asvs-status`` would misattribute its own numbers to the query command.
    """
    generated = datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
    return [
        f"# {label} scorecard={sc.ref()} engine={en.ref()}",
        f"#   scorecard: freshness={sc.freshness} upstream={sc.upstream} "
        f"remote-knowledge={sc.remote_knowledge}",
        f"#   engine:    freshness={en.freshness} upstream={en.upstream} "
        f"remote-knowledge={en.remote_knowledge}",
        f"#   generated={generated}",
    ]


def reviewer_line(cells: list[Cell], exceptions: Mapping[str, str]) -> str:
    """How many GRADED cells carry no recorded reviewer, split by absent key, blank value and (only
    when there is one) a structured table naming nobody, and how many of those the gate covers or
    would refuse. See :func:`audit_reviewers`.

    The line is printed even when every count is zero, so "none missing" and "the line was dropped"
    cannot look alike. Every id is named, uncapped, because a truncated list reads as a complete one.
    """
    a = audit_reviewers(cells, exceptions)

    def named(ids: tuple[str, ...]) -> str:
        return f" ({', '.join(ids)})" if ids else ""

    # Printed only when non-zero, so a record with no such cell reads byte-for-byte as before.
    unnamed = (
        f", {len(a.unnamed)} with a structured value naming no reviewer and no review_notes"
        f"{named(a.unnamed)}"
        if a.unnamed
        else ""
    )
    line = (
        f"reviewer {len(a.absent) + len(a.blank) + len(a.unnamed)} of {a.graded} graded cells "
        "record no reviewer: "
        f"{len(a.absent)} with no reviewed_by key{named(a.absent)}, "
        f"{len(a.blank)} with it blank{named(a.blank)}{unnamed}. "
        "Unrecorded is not unreviewed; the record cannot say which. "
        f"Covered: {len(a.by_decision)} by an owner closure{named(a.by_decision)}, "
        f"{len(a.by_exception)} by the record's [[reviewer_exception]] list{named(a.by_exception)}; "
        f"{len(a.refused)} verify would refuse{named(a.refused)}"
    )
    if a.stale:
        line += "; STALE exception entries, remove them: " + ", ".join(
            f"{cid} ({why})" for cid, why in a.stale
        )
    return line


def reviewed_by_form_line(cells: list[Cell]) -> str:
    """How many cells carry ``reviewed_by`` in each form, over ALL cells (BACKLOG #2168).

    Only two forms remain: the loader refuses the legacy plain string, so no count of it could be
    anything but zero. A zero prints too, so "none" and "the line was dropped" cannot look alike.
    """
    states = Counter(c.reviewer_state for c in cells)
    return (
        f"reviewed_by form over {len(cells)} cells: "
        f"{states['structured']} structured (reviewer, ref, date), "
        f"{states['absent'] + states['blank']} with no value. A legacy plain string is refused "
        "at load (BACKLOG #2168)"
    )


def status_lines(
    cells: list[Cell], reviewer_exceptions: Mapping[str, str] | None = None
) -> list[str]:
    """``--status`` proper: what the scorecard SAYS, computed on every call and cached nowhere.

    Nothing here is persisted, because a cached query result would be document number 69 in a corpus
    where 68 documents assert a tally and approximately one is correct — stale in the same way, for
    the same reason, with more authority because a tool produced it.

    **This is a pure read of the scorecard and it names what it therefore cannot see.** Whether an
    anchor still RESOLVES is a fact about the engine tree, costs a 40-second pass, and is what
    :func:`verify` is for. Printing a structural tally under a heading that implies resolution health
    would be the same overstatement the summary line was just corrected for.
    """
    parts, total = verdict_breakdown(cells)
    examined = sum(1 for c in cells if c.verdict in EXAMINED_VERDICTS and c.last_verified)
    inherited = sum(1 for c in cells if c.verdict in DECIDED_VERDICTS and not c.last_verified)
    closed = sum(1 for c in cells if c.decision_closed)
    anchors = sum(len(c.evidence) for c in cells)
    anchored_cells = sum(1 for c in cells if c.evidence)
    paths = {a.path for c in cells for a in c.evidence}
    absences = sum(len(c.absence) for c in cells)
    provable = sum(1 for c in cells for a in c.absence if a.observable)
    unevidenced = sum(
        1 for c in cells if c.verdict in DECIDED_VERDICTS and not c.evidence and not c.absence
    )
    pct = (100.0 * examined / total) if total else 0.0
    # Externally-blocked fails, and -- the part that matters -- whether anyone has re-probed the
    # thing blocking them lately. Printed even when the count is zero, so "no blockers" and "the
    # blocker section was dropped from the renderer" cannot look alike.
    blocked = [c for c in cells if c.blocker is not None]
    today = datetime.date.today()
    overdue = [
        (c.id, c.blocker.days_overdue(today))
        for c in blocked
        if c.blocker is not None and c.blocker.days_overdue(today) > 0
    ]
    blocker_line = f"blocked {len(blocked)} fail cell(s) held by an external condition"
    if overdue:
        blocker_line += "; RE-PROBE OVERDUE: " + ", ".join(
            f"{cid} by {n}d" for cid, n in sorted(overdue, key=lambda x: -x[1])
        )
    elif blocked:
        blocker_line += "; all re-probes current"
    return [
        f"cells {total}: " + ", ".join(f"{c} {v}" for v, c in parts),
        blocker_line,
        f"examined {examined} of {total} ({pct:.1f}%) against the pinned text; "
        f"{inherited} decided with no last_verified; {closed} closed by owner decision",
        reviewer_line(cells, reviewer_exceptions or {}),
        reviewed_by_form_line(cells),
        f"evidence {anchors} anchors in {anchored_cells} cells over {len(paths)} paths; "
        f"{unevidenced} decided cells carry neither an anchor nor an absence claim",
        f"absence {absences} claims, {provable} of them carrying an observable "
        "(the rest cannot be proved by execution)",
        "NOT CHECKED here: whether any anchor still resolves, whether any absence claim is still "
        "true, and completeness against the corpus. --status is a pure read of the scorecard; run "
        "verify for those",
    ]


def form_summary(findings: Findings) -> list[str]:
    """The derived-``form`` split, printed beside the resolved count — WITH its denominator.

    A bare "1,479 code" is unreadable: unreadable against what? So this prints the population it
    classified, the population it could not, and the population it never saw, on the principle that a
    broken run and a clean run must not look alike. The parts sum to ``checked_anchors`` by
    construction and the reader can check that without leaving the line.

    **Nothing downstream consumes this.** It is the record's rendered face telling the truth about
    what its evidence is made of, which is not the same act as scoring it. ``doc`` and ``foreign``
    anchors are not weaker claims — they are claims no structural or executable check can ever reach,
    which is a fact about the CHECK, not about the cell.
    """
    n = findings.anchor_forms
    located = findings.located_anchors
    unlocated = findings.checked_anchors - located
    prose = n["doc"] + n["foreign"]
    pct = (100.0 * prose / located) if located else 0.0
    out = [
        f"  form of the {located} anchor(s) that located: {n['code']} code, "
        f"{n['doc']} doc (docstring or # comment), {n['foreign']} foreign (not a Python file), "
        f"{n['undetermined']} undetermined (Python that would not parse)"
    ]
    if unlocated:
        out.append(
            f"  {unlocated} further anchor(s) did NOT locate (GONE or AMBIGUOUS, reported below) and "
            "carry no form: there is no landing site to classify"
        )
    covered = findings.checked_sym_ctx
    out.append(
        f"  sym/ctx asserted on {covered} of {findings.checked_anchors} anchor(s)"
        + (
            "; the rest assert neither, and absence of the field is NOT agreement"
            if covered < findings.checked_anchors
            else ""
        )
    )
    out.append(
        f"  {prose} of {located} ({pct:.1f}%) resolve into prose or a non-Python file, which no "
        "structural or executable check reaches, ever. That is a LABEL and not a demotion -- "
        "documentation is legitimate ground for a documentation requirement -- and it feeds no "
        "verdict, no completeness check and no exit code here"
    )
    return out


def _run_prove_absences(scorecard: Path, root: Path) -> int:
    """The ``--prove-absences`` entry point: execute-prove every absence claim (see
    :func:`prove_absences`). Needs no corpus — it applies mutations, it does not grep for patterns.

    Held to verify's footing (BACKLOG #5461): the root must be a directory that does not hold the
    record (:func:`check_root`), the provenance header names both trees before anything is read,
    and a record with no cells, or with cells but no absence claim, is refused rather than reported
    as a clean pass over nothing. So is a pass where every claim was skipped for want of a
    ``mutation_path``: it proved nothing, so it exits 2 rather than 0.
    """
    try:
        check_root(scorecard, root)
    except ScorecardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2  # could not measure — never 0, never confused with "clean"
    for line in provenance_from(
        repo_stamp(scorecard), repo_stamp(root), label="asvs-prove-absences"
    ):
        print(line)
    try:
        cells = load_scorecard(scorecard)
    except ScorecardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2  # could not measure — never 0, never confused with "clean"
    if not cells:
        print(
            f"error: the scorecard {scorecard} holds no cells, so there is nothing to prove; an "
            "empty record is not a clean one",
            file=sys.stderr,
        )
        return 2
    # Cells with no absence claim are the same pass over nothing: the summary would read `saw 0`
    # and the run would exit 0, which a CI step reads as every claim proved.
    if not any(c.absence for c in cells):
        print(
            f"error: the scorecard {scorecard} holds no absence claims, so there is nothing to "
            "prove; a record with none to prove is not a proved one",
            file=sys.stderr,
        )
        return 2
    findings = prove_absences(cells, root)
    # `saw N` is the denominator, and it comes FIRST because the parts are unreadable without it: a
    # run over 276 claims and a run over zero otherwise print counter sets that look equally
    # plausible. The three outcome counters deliberately do not sum to it -- eight problem-only
    # outcomes increment nothing -- so the remainder is derivable and the gap is the point rather
    # than a rounding error. See `Findings.proved_absences` for the closing arithmetic.
    print(
        f"prove-absences: saw {findings.checked_absences} absence claim(s); "
        f"proved {findings.proved_absences} by mutation; "
        f"{findings.static_screened} static-screened; {findings.skipped_absences} skipped; "
        f"{len(findings.problems)} problem(s)"
    )
    # Advisories are reported, never fatal -- but they have to be REPORTED. A scratch tree rebuilt
    # mid-pass is the only signal that an observable wrote into the tree it was measuring, and it
    # would otherwise be visible nowhere at all: `ok` ignores advisories and the summary counts them
    # in nothing.
    for a in findings.advisories:
        print(f"  NOTE {a}", file=sys.stderr)
    for p in findings.problems:
        print(f"  FAIL {p}", file=sys.stderr)
    # A pass where every claim was SKIPPED raised no problem, so `ok` held and it exited 0 with
    # `proved 0`, which a CI step reads as every claim proved (BACKLOG #5461). It measured nothing.
    # A pass that screened but proved none still exits 0: a screen is a measurement, if not a proof.
    if findings.skipped_absences == findings.checked_absences:
        print(
            "error: every absence claim was skipped because none names a mutation_path, so this "
            "run neither proved nor screened any claim; a run that measured nothing is not a pass",
            file=sys.stderr,
        )
        return 2  # could not measure — never 0, never confused with "clean"
    return 0 if findings.ok else 1


def _run_status(scorecard: Path, root: Path) -> int:
    """The ``--status`` entry point: provenance first, then what the scorecard says. No corpus needed.

    Exit 0 on a successful read and 2 when the scorecard cannot be loaded. NEVER 1 — this is a query,
    not a gate, and a query that borrows the gate's failure code will eventually be wired into CI as
    one. The gate is :func:`verify`.
    """
    for line in provenance_lines(scorecard, root):
        print(line)
    try:
        cells = load_scorecard(scorecard)
        exceptions = load_reviewer_exceptions(scorecard)
    except ScorecardError as exc:
        # The provenance header is already out, so even this failure is attributable to a ref.
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for line in status_lines(cells, exceptions):
        print(line)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify or render the ASVS scorecard (ADR 0156).")
    ap.add_argument("--scorecard", type=Path, required=True)
    # Not required: --prove-absences applies mutations and never greps for patterns, so it needs no
    # corpus. Verify mode still does; that is enforced after parsing, not by argparse.
    ap.add_argument("--corpus", type=Path, required=False)
    # DEFAULT None, not Path.cwd(), so verify mode can tell "the caller chose this tree" from "the
    # caller said nothing and got wherever the shell happened to be". Those printed identically and
    # the difference is a factor of seven.
    #
    # Measured 2026-08-18. The vault carries its own tracked copy of `messagefoundry/` (279 files,
    # last touched 2026-07-26) because the publish machinery maintains one. Run from the vault, which
    # is where the record lives and therefore where a person naturally runs this:
    #
    #     --root <engine>   ->   183 of 2090 stale,    0 fatal, exit 0
    #     --root <default>  ->  1273 of 2033 stale,  269 fatal, exit 1
    #
    # Both self-consistent, both silent about which tree they read. `--status` then printed
    # `engine=<the vault's own commit>` labelled `freshness=CURRENT` -- the one field that would have
    # exposed the substitution inherited it, because the substituted tree really was current.
    ap.add_argument(
        "--root",
        type=Path,
        default=None,
        help="tree the evidence anchors point into (REQUIRED to verify and to prove absences; "
        "--status defaults to cwd)",
    )
    ap.add_argument("--render", type=Path, help="write the generated CURRENT.md here")
    # A separate, opt-in mode: prove each absence claim BITES by applying its mutation to a scratch
    # copy and requiring its observable to go red. Opt-in because it spawns a pytest subprocess per
    # provable claim; kept out of the default verify path, which stays purely static.
    ap.add_argument(
        "--prove-absences",
        action="store_true",
        help="execute-prove absence claims (apply mutation to a scratch tree, require observable red)",
    )
    # A QUERY, not a gate: a ref-stamped read of the scorecard, no corpus, no engine tree, no network,
    # nothing cached to disk. It exists because the dominant token cost of ASVS work is not reading
    # the record, it is reconciling two readings of it that were taken at different refs and printed
    # identically. There is deliberately NO --fetch: see `_git` on why a query must not mutate.
    ap.add_argument(
        "--status",
        action="store_true",
        help="print the provenance line and the scorecard's own counts, then exit (no corpus needed)",
    )
    # NO --anchor-sha injected by CI. The anchor is the commit the EVIDENCE was read on — a property
    # of the assessment, recorded in [scorecard].anchor_commit. Passing ${{ github.sha }} made the
    # rendered file differ on every run, so the drift check could never pass: a gate that cannot go
    # green is as useless as one that cannot go red, and this one shipped that way.
    args = ap.parse_args(argv)
    # ONE GUARD AROUND EVERY MODE (BACKLOG #5462). Each entry point caught `ScorecardError` alone, so
    # a record that is not TOML or not UTF-8, or any failure nobody listed, escaped as a traceback on
    # exit 1: a code --status promises never to return, and one verify reserves for findings. The
    # traceback also carried the exception's message, which can quote the record onto a CI log.
    #
    # BROAD ON PURPOSE, and it is not a swallow: the failure is reported and the run exits 2, "could
    # not measure". A list of classes written from the failures seen so far is exactly the gap this
    # closes. Only the CLASS of an unexpected failure crosses to the output; a `ScorecardError` is
    # this module's own refusal and keeps its message. `KeyboardInterrupt` and `SystemExit` are not
    # `Exception`, so they still propagate.
    try:
        return _dispatch(args)
    except ScorecardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - CLI boundary; reported by class, exit 2, see above
        print(
            f"error: the scorecard run stopped on {type(exc).__name__} before it completed. Its "
            "message is withheld because it can quote the record. A run that did not complete is "
            "exit 2: neither a pass nor a finding, whatever it printed before it stopped",
            file=sys.stderr,
        )
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    """Every mode after argument parsing. :func:`main` guards it, so whatever escapes is exit 2."""
    # `--status` is the one-second answer to "what does the record say" and needs NO engine tree, so
    # it keeps the cwd default. Making it required here would put an engine checkout between a person
    # and the only fast, correct read of the record -- which is the other half of the problem.
    if args.status:
        return _run_status(args.scorecard, args.root or Path.cwd())

    # VERIFY AND PROVE-ABSENCES from here. The anchors and the mutations are claims about a specific
    # tree, so a pass that did not name one is not a measurement of anything in particular. Prove
    # mode defaulted to the working directory until BACKLOG #5461: run from the vault, it proved
    # claims against the vault's own stale engine copy and reported success.
    if args.root is None:
        print(
            "error: --root is required to verify or to prove absences -- the anchors and mutations "
            "are claims about a specific tree, and an unnamed tree makes the result unattributable. "
            "Pass the engine checkout explicitly. (--status still defaults to the working "
            "directory.)",
            file=sys.stderr,
        )
        return 2  # could not measure — never 0, never confused with "clean"

    if args.prove_absences:
        return _run_prove_absences(args.scorecard, args.root)

    # The containment refusal is NOT here: it moved into `verify`, which every caller reaches. The
    # `except ScorecardError` below already maps it to exit 2, so the CLI behaviour is unchanged.
    if args.corpus is None:
        print(
            "error: --corpus is required to verify the scorecard (only --prove-absences may omit it)",
            file=sys.stderr,
        )
        return 2

    try:
        findings = verify(args.scorecard, args.corpus, args.root)
    except ScorecardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2  # could not measure — never 0, never confused with "clean"

    cells = load_scorecard(args.scorecard)
    # EVERY verdict state, derived from the type and reconciled against the cell count before it is
    # printed (BACKLOG #1012). This line used to enumerate five states and state a sixth-state total --
    # 344 components against a stated 345 -- because the enumeration was retyped here by hand and
    # `needs-review` was never added to it. It is the line people quote, so it was quoted wrong all day.
    try:
        parts, total = verdict_breakdown(cells)
    except ScorecardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2  # could not measure — never 0, never confused with "clean"
    breakdown = " / ".join(f"{c} {v}" for v, c in parts)
    # THE HEADLINE CARRIES ITS COORDINATES TOO, on the same stream as the numbers it describes.
    #
    # Fixing only the stale-anchor sentence would have left the line people actually quote — the
    # verdict breakdown — bare, and on a CLEAN record (no advisories) the whole run printed no ref
    # anywhere at all. That is the same defect one line up from where it was fixed.
    #
    # Stamps are taken ONCE here and reused by the stale-anchor sentence below, so this costs no
    # extra git work; it moved the existing cost earlier and made it unconditional.
    sc_stamp = repo_stamp(args.scorecard)
    en_stamp = repo_stamp(args.root)
    for line in provenance_from(sc_stamp, en_stamp, label="asvs-verify"):
        print(line)
    print(
        f"scanned {total} cells "
        f"({breakdown}); "
        # "verified" OVERCLAIMED, on the line that IS the record's rendered face. An anchor check
        # proves the token is present and unique in the file. It does not prove the statement still
        # executes under the control flow the cell reasoned about, and it cannot prove the cell's
        # conclusion follows from it -- `expect` is matched as a substring, so a statement that moved
        # inside a `try`, into another function, or under a different condition still resolves.
        # Measured instance: 15.3.1 sat at `pass` with every anchor resolving while the control it
        # named had a hole, found only by EXECUTING the code. A summary that says "verified" invites
        # exactly the inference the tool cannot support.
        f"resolved {findings.checked_anchors} evidence anchors "
        f"(token present and unique -- NOT proof the control operates) "
        f"and checked {findings.checked_absences} absence claims"
    )
    # Beside the resolved count, and deliberately not folded into it: WHAT those anchors resolve into.
    # "Resolved 1,980" reads as 1,980 pieces of code evidence; roughly a quarter of them are prose or a
    # non-Python file that no structural or executable check will ever reach. See `form_summary`.
    for line in form_summary(findings):
        print(line)
    for a in findings.advisories:
        print(f"  DRIFT {a}", file=sys.stderr)
    if findings.advisories:
        # DENOMINATOR: anchors that LOCATED, not anchors that were CHECKED. Only a located anchor can
        # produce a line-drift advisory — a GONE or AMBIGUOUS one raises a problem and returns before
        # the line is ever compared — so `checked_anchors` counted a population part of which cannot
        # contribute to the numerator. The two agree only while GONE and AMBIGUOUS are both zero,
        # which is to say the error is invisible on a clean record and appears on a dirty one.
        located = findings.located_anchors
        # NUMERATOR: the one producer this sentence describes. See `Findings.advisory_kinds`.
        stale = findings.advisory_kinds["line"]
        # THE REFS GO INSIDE THE SENTENCE, not in a header above it, for two independent reasons.
        # `form_summary` prints to stdout and this prints to stderr, so a header would attach the
        # coordinates to a different stream and interleave unpredictably. And a number leaves a log
        # by being copied as a sentence, never as a neighbourhood — every transcription defect on
        # record kept the figure and dropped the surrounding qualification.
        sc_ref, en_ref = sc_stamp.ref(), en_stamp.ref()
        pct = 100.0 * stale / located if located else 0.0
        print(
            f"  {stale} of {located} LOCATED anchors ({pct:.1f}%) carry a stale line number, "
            f"measured at scorecard={sc_ref} engine={en_ref}: the evidence is present and unique, "
            "only the recorded position is wrong. NOT fatal, and re-anchoring is bookkeeping rather "
            "than assessment — but the percentage is the thing to watch, because it only ever grows "
            "between re-anchor passes. THOSE TWO REFS ARE PART OF THE NUMBER: re-derived at any "
            "other pair this is a DIFFERENT MEASUREMENT, not a correction of this one.",
            file=sys.stderr,
        )
        # Every other producer, named and counted apart. Folding these in is what let one injected
        # `sym` mismatch print as a 184th anchor "carrying a stale line number" while 183 did.
        # No `and n` filter: `advisory_kinds` is only ever written by `advise`, and `Counter` returns
        # 0 for a missing key WITHOUT inserting one, so a zero-valued kind is unreachable. Guarding
        # against it would tell a reader the opposite.
        others = [(k, n) for k, n in sorted(findings.advisory_kinds.items()) if k != "line"]
        if others:
            named = ", ".join(f"{n} {k}" for k, n in others)
            print(
                f"  plus {sum(n for _, n in others)} advisory(ies) that are NOT line drift "
                f"({named}), counted apart: one anchor can raise three, and neither a scratch-tree "
                "advisory nor an absence claim's view or unread-path advisory is about an anchor at all.",
                file=sys.stderr,
            )
    for p in findings.problems:
        print(f"  FAIL {p}", file=sys.stderr)

    # RENDER IS NOT GATED ON `findings.ok`, and un-gating it is the point.
    #
    # It used to be `if args.render and findings.ok`, which coupled two unrelated things: the render is
    # derived from CELLS (verdicts, levels, dates), while `problems` is overwhelmingly about ANCHORS --
    # a token that moved, went ambiguous, or vanished. An anchor problem does not change a single
    # number in the rendered table, yet it made the only sanctioned command refuse to write it.
    #
    # So ANCHOR RED BECAME RENDER RED, and then render red became a stale committed entry point, which
    # is what reddened the scheduled arm for eight consecutive days through 2026-08-18. The fix for a
    # drifted render was to run the render -- and the drift itself was blocking that.
    #
    # The exit code is UNCHANGED and still `findings.ok`: this makes the artifact current, it does not
    # make a failing run look clean. `load_scorecard` has already succeeded by here (a malformed record
    # raises and returns 2 far above), so `cells` is valid whatever the anchors are doing.
    if args.render:
        anchor = load_meta(args.scorecard).get("anchor_commit", "unrecorded")
        # The spread is computed HERE rather than inside `render_current`, because measuring how far
        # each base is from the checked tree needs the engine checkout and `render_current` is a pure
        # function of the cells. Keeping it pure is what lets the renderer be unit-tested against a
        # fixture with no repository at all.
        spread = base_spread(cells, anchor)
        # The PURE spread goes into the file. `base_spread` reads only the record, so this line moves
        # when the record moves and at no other time -- which is the property a committed artifact
        # needs. See `_base_line` for what happens when a moving number gets committed.
        # `newline=""` IS LOAD-BEARING AND ITS ABSENCE IS INVISIBLE ON LINUX. Without it Python
        # translates every `\n` this renderer emits into `os.linesep`, so the same command produces
        # an LF file on the CI runner and a CRLF file on a maintainer's Windows box. The committed
        # blob is LF, so a Windows re-render rewrites ALL 163 lines -- and the real change hides
        # inside a diff that looks like a legitimate large edit rather than like corruption.
        #
        # That is worse than a cosmetic annoyance because of what sits downstream: the `render-drift`
        # job re-renders and fails on any diff, so promoting it to a REQUIRED context (which is the
        # obvious fix for the published view going stale) would make this re-render mandatory on
        # every verdict-moving PR -- marching every Windows contributor into the corruption by
        # default. Fix the tool first; then the gate is safe to require.
        #
        # `apply.py`'s writer already does this (`newline=""` at its own `write_text`), so the repo
        # agreed with itself about the answer and this one call site was simply missed.
        args.render.write_text(
            render_current(cells, anchor_sha=anchor, spread=spread),
            encoding="utf-8",
            newline="",
        )
        print(f"rendered {args.render}")

    # The distance to the checked tree, on STDERR and committed by nobody. It is real information --
    # it is how you see that the widest cohort was verified 500 commits ago -- it simply cannot live
    # in a file, because it changes on every engine commit rather than on every record change.
    if args.root is not None and (refs := {c.verified_at for c in cells if c.verified_at}):
        behind = ref_distances(args.root, refs)
        if behind:
            lo, hi = min(behind.values()), max(behind.values())
            # ONE number when they coincide: "spanning 6 to 6" reads as a measurement error.
            span = f"{lo}" if lo == hi else f"{lo} to {hi}"
            print(
                f"  {len(behind)} of {len(refs)} verdict base(s) resolve in the checked tree, "
                f"spanning {span} commit(s) behind its HEAD. NOT rendered into the entry point: this "
                "number moves on every engine commit, so committing it would red the drift gate on "
                "merges that changed nothing about the record.",
                file=sys.stderr,
            )
        else:
            # Absent is not zero. Say which, for the same reason every other count here names its base.
            print(
                f"  0 of {len(refs)} verdict base(s) resolve in the checked tree, so no distance "
                "could be measured. That is NOT a distance of zero -- the refs may predate this "
                "checkout's history, or the tree may be shallow.",
                file=sys.stderr,
            )

    return 0 if findings.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
