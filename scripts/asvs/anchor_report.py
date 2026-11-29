# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""WHICH SECURITY-SCORECARD ANCHORS STOPPED RESOLVING WHEN THE ENGINE CODE MOVED?

BACKLOG #1405. An **anchor** is a citation from one graded requirement to a line of engine code. The
**scorecard** is the record those requirements live in, and it is not tracked in this repository. The
**verifier** (``scorecard.py``) is the instrument that reads the record; a graded row exists whether
or not any job is running.

**Measured 2026-08-31: no workflow in this repository commits or pushes a change to the scorecard.**
Two workflows reference it, and both only as INPUT to the verifier. So there is no writer anywhere in
the merge path, and an anchor breaks silently -- most often **because the code got better and the fix
deleted the line the anchor quoted**. The engine is not less secure when that happens and the record
is not broken; the evidence went stale, and nothing noticed.

**WHAT THIS ADDS THAT ``scorecard.py --root ... --corpus ...`` DID NOT, because the detection itself
was already there.** ``check_anchors`` has always found a token that is GONE or AMBIGUOUS. Three
things stopped it being usable as an engine-side report, and this module fixes those rather than
re-implementing the check:

1. **It names the graded row in every finding.** Cell identifiers paired with file paths enumerate
   what IS covered over a closed requirement set, which hands out what is NOT by subtraction. This
   repository's run logs are public, so that output cannot go in one. See the disclosure rule below.
2. **Verify mode requires a ``--corpus``** and re-runs completeness, pinning and absence checks. Those
   are questions about the RECORD, answered where the record lives. "Did this engine change break a
   citation" is a question about the ENGINE, and it needs no corpus.
3. **It has no notion of a change.** :func:`changed_paths` narrows the population to files a given
   range touched, so a run can say what THIS change broke rather than what is outstanding overall.

**IT REPORTS. IT DOES NOT REWRITE, and that is a constraint rather than an omission.** An anchor that
MOVED and an anchor that was WRONG WHEN WRITTEN need different responses from a human, and a tool
cannot tell them apart -- ``check_anchors`` sets out the four causes of a vanished token at its own
GONE branch, and only two of them are re-anchors. Silently re-pointing one hides the other two.
``anchor_provenance.py`` is the tool that separates moved from born-wrong, and it also proposes
nothing.

**AN EMPTY RESULT FROM A SOURCE THIS COULD NOT READ IS UNKNOWN, NOT ZERO.** EVERY failure to read the
record is :data:`EXIT_INSTRUMENT` -- at least a missing scorecard, an unparseable one, a row the
reader rejects, and a record carrying no anchors. None of them may print "nothing stale": a
clean-looking zero off a broken read is the exact failure this item exists to prevent, and exit
:data:`EXIT_FINDINGS` off one is worse, because that code asserts a measurement that never happened.

A failure AFTER the record loads is :data:`EXIT_INSTRUMENT` too -- at least a git that is missing or
hangs, a cited file that will not open, and a console that cannot encode the report.

A git range that would not resolve is NOT in that class and does not exit 2. Git ran and answered
non-zero, the anchor population was read, so the main answer stands; only the narrowing is
unavailable, and it says UNKNOWN in its own row rather than printing a zero.

Usage::

    python scripts/asvs/anchor_report.py --scorecard <vault>/docs/security/asvs-scorecard.toml \\
        --root <engine checkout> [--changed-since <ref>] [--strict]
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import hashlib
import os
import stat
import subprocess  # nosec B404 - fixed argv, no shell; see _git
import sys
import traceback
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# The sibling verifier, imported by PATH rather than as a package: ``scripts/asvs`` has no
# ``__init__.py``, and the vault runs these tools as bare scripts from its own working directory.
# Inserting this file's own directory is what makes ``import scorecard`` resolve there as well as
# here -- the same line, for the same reason, as ``anchor_provenance.py``.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from scorecard import (  # noqa: E402
    ANCHOR_AMBIGUOUS,
    ANCHOR_GONE,
    ANCHOR_LOCATED,
    Cell,
    load_scorecard,
    locate_anchor,
)

#: The instrument ran and either found nothing or is in advisory mode.
EXIT_OK = 0
#: Anchors that no longer resolve, under ``--strict`` only. Advisory by default, matching
#: ``prove_report.py``: the finding is about a record this repository cannot edit, so failing an
#: engine pull request on it would block work nobody on that pull request can unblock.
EXIT_FINDINGS = 1
#: The instrument could not measure. NEVER suppressed by advisory mode, and never 0.
EXIT_INSTRUMENT = 2

#: The cited file is not in the engine tree at all. Kept apart from :data:`ANCHOR_GONE` because the
#: two have different first questions -- "was this file moved or deleted" against "was this statement
#: rewritten" -- and merging them costs a reader the answer.
PATH_MISSING = "path_missing"

#: Every outcome that means the citation no longer reaches the code it claims to. ``ambiguous`` is
#: here because a token occurring more than once locates nothing: the anchor cannot fail, so it
#: certifies nothing, which is the reason ``check_anchors`` treats it as fatal rather than as drift.
UNRESOLVED = (PATH_MISSING, ANCHOR_GONE, ANCHOR_AMBIGUOUS)

#: Windows' invalid-name error, and its symlink-loop error.
_ERROR_INVALID_NAME = 123
_ERROR_CANT_RESOLVE_FILENAME = 1921


@dataclass(frozen=True)
class AnchorOutcome:
    """One anchor's result, carrying NO cell identifier -- see the disclosure rule below.

    The omission is structural rather than a filter applied on the way out. A field that exists is a
    field a later edit can print, and every suppression this repository has lost was lost that way.
    """

    path: str
    status: str


#: THE DISCLOSURE RULE, stated once where the type is defined. The ASVS VOCABULARY is public: anchor,
#: scorecard, verifier, stale. The CONTENT is not. A path-to-requirement map enumerates what is
#: covered over a closed domain, so publishing it hands out the gaps by subtraction. This module
#: therefore writes, itself, only: its own fixed text; counts; file paths (the ``--scorecard`` and
#: ``--root`` paths, as pathlib renders them, and each cited path that no longer resolves); the
#: scorecard's sha256 content digest, cut to 16 hex digits; the engine's HEAD commit SHA, cut to
#: 12, or the word "unresolved"; the ``--changed-since`` argument as given; exception class names;
#: code locations as
#: ``file:function:line``, with a count of frames dropped; and argparse's own usage, help and error
#: text, which can echo a command-line argument. Never a requirement identifier, a verdict, a
#: coverage figure or an exception message. There is deliberately no flag to opt back in, because
#: the safe place to read per-row detail is the verifier, run where the record lives. What the
#: interpreter writes itself is outside this list: at least the traceback of an exception raised
#: before the guard in :func:`main`, as in argument parsing, and of an exception that is not an
#: ``Exception``, such as ``KeyboardInterrupt``, which escapes that guard.
#: ``test_every_output_line_is_a_kind_the_disclosure_rule_allows`` pins the report's lines and the
#: git NOTE line; it does not pin the refusal lines or argparse's text.
#:
#: THE RULE COVERS ERROR PATHS, which is where output stops being reviewed and where this module has
#: already lost it once. See :func:`_refuse_unreadable`.


def _read_cited(target: Path) -> str | None:
    """The cited file's text, or None when it is not there.

    ``stat`` rather than ``Path.is_file``, which answers False on ANY stat failure and so would
    report a file this run could not examine as a file that is missing. Only the errors that mean
    "not there" are None; any other reaches the guard in :func:`main`.
    """
    try:
        mode = target.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if _names_no_file(exc):
            return None
        raise
    if not stat.S_ISREG(mode):
        return None
    return target.read_text(encoding="utf-8", errors="replace")


def _names_no_file(exc: OSError) -> bool:
    """A name this filesystem cannot hold, or a symlink loop, which reaches no file on any platform.

    A Windows error is judged by its ``winerror`` alone. CPython gives EINVAL to every Windows error
    it has no mapping for, at least 64, 1117, 1920 and 362, so EINVAL says nothing about the name.
    """
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in (_ERROR_INVALID_NAME, _ERROR_CANT_RESOLVE_FILENAME)
    return exc.errno in (errno.ENAMETOOLONG, errno.ELOOP)


def audit(cells: list[Cell], root: Path) -> list[AnchorOutcome]:
    """Resolve every anchor against ``root``, using the verifier's own locator.

    ``scorecard.locate_anchor`` is called rather than mirrored. A second definition of "does this
    token resolve" would make any disagreement between this report and the gate a disagreement
    between two matchers instead of a fact about the record, and this repository has already paid for
    that class of defect elsewhere.
    """
    text_cache: dict[Path, str | None] = {}
    out: list[AnchorOutcome] = []
    for cell in cells:
        for anchor in cell.evidence:
            target = root / anchor.path
            if target not in text_cache:
                text_cache[target] = _read_cited(target)
            text = text_cache[target]
            if text is None:
                out.append(AnchorOutcome(anchor.path, PATH_MISSING))
                continue
            out.append(AnchorOutcome(anchor.path, locate_anchor(text, anchor.expect).status))
    return out


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # Read-only git, fixed argv, no shell. Every argument is a ref the caller named or a literal.
    return subprocess.run(  # nosec B603 B607 - fixed argv, no shell; read-only git
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def changed_paths(root: Path, since: str) -> set[str] | None:
    """Repository-relative paths the range ``since...HEAD`` touched, or None when git would not say.

    **None is not an empty set and the caller must not merge them.** An empty set means the range
    resolved and touched nothing; None means the question was never answered. Reporting "no anchors
    in the changed files" off a failed ``git diff`` is the same clean-looking zero this whole module
    exists to refuse, and it is the cheaper mistake to make because the output looks identical.

    ``--no-renames`` because a rename lists only its NEW path, and an anchor that still cites the
    old one is exactly the anchor this range broke.
    """
    proc = _git(root, "diff", "--no-renames", "--name-only", f"{since}...HEAD")
    if proc.returncode != 0:
        return None
    return {line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()}


def _head(root: Path) -> str:
    # `git rev-parse HEAD` ECHOES THE LITERAL "HEAD" on failure, so an unchecked read stamps a
    # header that reads as a deliberate value. anchor_provenance.py records the same trap.
    proc = _git(root, "rev-parse", "HEAD")
    return proc.stdout.strip() if proc.returncode == 0 else "unresolved"


def provenance(tool: str, scorecard: Path, root: Path) -> str:
    """The header line naming the record and engine a report measured. Shared with
    ``restatement_report.py`` so the digest is computed in one place."""
    # NO NUMBER A REPORT PRINTS IS A FACT WITHOUT THE PAIR IT WAS MEASURED AGAINST. The scorecard is
    # identified by content digest rather than by a ref: it lives in a different repository, so a
    # ref printed here would name a commit the reader cannot resolve from this one.
    digest = hashlib.sha256(scorecard.read_bytes()).hexdigest()[:16]
    return f"# {tool} scorecard=sha256:{digest} engine={_head(root)[:12]}"


def summarise(
    outcomes: list[AnchorOutcome],
    *,
    scorecard: Path,
    root: Path,
    changed: set[str] | None,
    since: str | None,
) -> list[str]:
    """The whole report: counts, then the files carrying an anchor that no longer resolves."""
    counts = Counter(o.status for o in outcomes)
    unresolved = [o for o in outcomes if o.status in UNRESOLVED]
    lines = [
        provenance("asvs-anchor-report", scorecard, root),
        "ASVS anchor report -- does each citation still reach the code it names?",
        f"  scorecard          : {scorecard}",
        f"  engine root        : {root}",
        f"  anchors examined   : {len(outcomes)}",
        f"  resolving          : {counts.get(ANCHOR_LOCATED, 0)}",
        f"  NOT RESOLVING      : {len(unresolved)}",
        f"    file missing     : {counts.get(PATH_MISSING, 0)} (the cited file is not in this tree)",
        f"    token gone       : {counts.get(ANCHOR_GONE, 0)} (file is here, the quoted text is not)",
        f"    ambiguous        : {counts.get(ANCHOR_AMBIGUOUS, 0)} (occurs more than once, so it "
        "locates nothing)",
    ]

    if since is not None:
        # BOTH TOTALS, ALWAYS. A subset printed alone gets quoted as the whole, and the two differ by
        # every anchor an EARLIER change broke -- which is most of them on a record nothing maintains.
        if changed is None:
            lines.append(
                f"  changed since      : {since} -- GIT WOULD NOT ANSWER, so the narrowing below is "
                "absent rather than empty"
            )
        else:
            hit = sorted({o.path for o in unresolved if o.path in changed})
            lines.append(f"  changed since      : {since} ({len(changed)} path(s) in the range)")
            lines.append(
                f"  NOT RESOLVING in a file THIS range touched : {len(hit)} of "
                f"{len({o.path for o in unresolved})} affected file(s)"
            )

    if unresolved:
        per_file = Counter(o.path for o in unresolved)
        lines.append("")
        lines.append(
            f"files carrying at least one anchor that no longer resolves ({len(per_file)}):"
        )
        # Sorted by count then path so the ordering is stable across runs and reviewable in a diff.
        lines.extend(f"  {n:>3}  {path}" for path, n in sorted(per_file.items(), key=_file_key))
        lines.append("")
        lines.append(
            "REPORTED, NOT REPAIRED. A vanished token has four causes and only two are re-anchors: "
            "it moved, it was renamed, THE GAP IT CERTIFIED WAS CLOSED (retire the anchor), or the "
            "control it named was removed (re-score). Read the row before touching the citation."
        )
    return lines


def _file_key(item: tuple[str, int]) -> tuple[int, str]:
    path, n = item
    return (-n, path)


def _refuse(message: str) -> int:
    # A stderr that cannot be written must not turn "could not measure" into another exit code.
    with contextlib.suppress(AttributeError, OSError, ValueError):
        sys.stderr.write(f"REFUSING: {message}\n")
    return EXIT_INSTRUMENT


def _refuse_unreadable(scorecard: Path, exc: BaseException) -> int:
    """Refuse a record that would not load, WITHOUT quoting the reader's own diagnostic.

    THE READER'S MESSAGE IS ASSESSMENT CONTENT. Nine of the ten refusals in
    ``scorecard.load_scorecard`` open by naming the graded row they rejected, and several quote the
    grading words in full. Interpolating the exception here therefore published a requirement
    identifier the first time a record went malformed -- onto stderr, which the workflow shipped
    beside this file sends to a public run log. The suppression above held only while every record
    loaded, and a property that holds only on the happy path is not a control.

    The exception's TYPE crosses and its MESSAGE does not. A class name carries nothing from the
    record, and it is the whole difference between "the file is unreadable" and "the file parsed and
    a row is malformed" -- so withholding the diagnostic costs the reader no triage. The detail stays
    where the record is, readable by the verifier run there.
    """
    return _refuse(
        f"the scorecard at {scorecard} could not be read ({type(exc).__name__}). The reader's own "
        "message is WITHHELD: it names the graded row it rejected, and this output goes to a public "
        "log. Read the detail where the record lives, with the verifier there."
    )


#: How many frames a refusal names, and how many of them are the outermost. Past the bound the
#: refusal keeps the outermost (``main`` and ``_measure``), a count of the frames it dropped, and
#: the innermost rest, so a deep stack cannot flood the log. Frames of this module between the two
#: ends are dropped with the rest.
_FRAMES_NAMED = 8
_ENTRY_FRAMES = 2


def _where(exc: BaseException) -> str:
    """The traceback's frames as ``file:function:line``, outermost first.

    A frame's location is CODE, not record content: a module's base name, a function name and a line
    number. The directory is dropped because it is the runner's checkout path, which says nothing
    about the defect. Read from the frames directly rather than through ``traceback.extract_tb``,
    which obeys ``sys.tracebacklimit`` (``0`` would name nothing) and reads every source line.
    """
    # THIS RUNS INSIDE THE LAST-RESORT GUARD, so it must not raise. An exception here would escape
    # main: exit 1, the findings code, and a chained traceback that prints the ORIGINAL exception's
    # message, which the refusal withholds, to the public log.
    try:
        names = [
            f"{Path(frame.f_code.co_filename).name}:{frame.f_code.co_name}:"
            f"{'?' if lineno is None else lineno}"
            for frame, lineno in traceback.walk_tb(exc.__traceback__)
        ]
        if len(names) > _FRAMES_NAMED:
            kept_inner = _FRAMES_NAMED - _ENTRY_FRAMES
            dropped = len(names) - _FRAMES_NAMED
            names = [*names[:_ENTRY_FRAMES], f"... ({dropped} more)", *names[-kept_inner:]]
        return " > ".join(names) or "unknown"
    except Exception as naming_exc:
        return f"unknown (naming the frames failed: {type(naming_exc).__name__})"


def _refuse_unfinished(exc: BaseException) -> int:
    """Refuse a run that failed after the record loaded, naming the exception's TYPE and WHERE.

    Its message can quote a path or a line of what was being read, and this output goes to a public
    log, so it stays behind for the same reason :func:`_refuse_unreadable` withholds the reader's.
    The frames are named: the guard in :func:`main` is broad, so a defect in this module lands here
    too, and a class name alone gives nobody a file or a line to start from.
    """
    return _refuse(
        f"the report could not finish ({type(exc).__name__}, at {_where(exc)}). This run is not "
        "evidence about any anchor, and the exception's own message is withheld because this "
        "output goes to a public log."
    )


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    # `python -OO` strips the docstring, and that must not become a traceback and exit 1.
    ap = argparse.ArgumentParser(description=(__doc__ or "ASVS anchor report\n").splitlines()[0])
    # REQUIRED, with no default. The record is not in this repository, so a default would name a path
    # here and quietly measure the wrong tree -- or nothing at all -- while printing a full report.
    ap.add_argument(
        "--scorecard",
        type=Path,
        required=True,
        help="the assessment record. It lives in a separate repository; there is no default",
    )
    ap.add_argument(
        "--root", type=Path, required=True, help="the engine checkout the anchors point into"
    )
    ap.add_argument(
        "--changed-since",
        metavar="REF",
        help="also report how many unresolved anchors sit in files REF...HEAD touched",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        help=f"exit {EXIT_FINDINGS} when any anchor no longer resolves (default: report only)",
    )
    return ap.parse_args(argv)


def _measure(args: argparse.Namespace) -> int:
    if not args.scorecard.is_file():
        return _refuse(
            f"no scorecard at {args.scorecard}. This run read nothing, so it is not evidence about "
            "any anchor. It must not print a zero."
        )
    if not args.root.is_dir():
        return _refuse(f"--root {args.root} is not a directory")

    # THE ROOT MUST NOT BE THE TREE THAT STORES THE RECORD. `scorecard.verify` refuses the same
    # pairing for the same reason, and the refusal is repeated rather than referenced because this
    # entry point never reaches that function: anchors resolved against the repository that holds the
    # record are self-consistent and wrong, and the vault carries its own tracked copy of the engine
    # sources for exactly that trap to fall into. Containment, not same-repository -- the sanctioned
    # run has both checkouts in one workspace.
    try:
        if args.scorecard.resolve().is_relative_to(args.root.resolve()):
            return _refuse(
                f"--root {args.root} CONTAINS the scorecard {args.scorecard}, so the anchors would "
                "be resolved against the tree that holds the record instead of the engine. That "
                "produces a self-consistent, wrong answer. Pass the engine checkout as the root."
            )
    except (OSError, ValueError):
        # A path that will not resolve is a question this cannot answer, and an unanswered safety
        # question is not a pass.
        return _refuse(f"could not resolve {args.scorecard} against {args.root} to compare them")

    try:
        cells = load_scorecard(args.scorecard)
    except Exception as exc:
        # BROAD ON PURPOSE, and the narrow clause it replaces is why. That clause enumerated
        # `(ScorecardError, OSError, ValueError)`, which reads as complete and is not:
        # `load_scorecard` subscripts the record directly in a dozen places, so a row missing `id`
        # raised KeyError straight past it -- a traceback, and exit 1, which is EXIT_FINDINGS. "I
        # could not measure this" then rendered as "I measured it, and citations are broken", which
        # inverts the one answer this tool exists to give. A longer list here would only be a fresher
        # incomplete one (SDS-3.6): the ways a record can fail to load are a property of the RECORD,
        # which lives in another repository and is not this module's to enumerate.
        #
        # This is the READ boundary and nothing else -- one call, whose only job is to turn the
        # record into cells. Every failure of it is an instrument failure, so every one of them is
        # EXIT_INSTRUMENT and none of them prints a total.
        return _refuse_unreadable(args.scorecard, exc)

    outcomes = audit(cells, args.root)
    if not outcomes:
        return _refuse(
            f"the scorecard at {args.scorecard} carries ZERO anchors. A report over an empty "
            "population would close on a reassuring zero that examined nothing."
        )

    changed = changed_paths(args.root, args.changed_since) if args.changed_since else None
    if args.changed_since and changed is None:
        # Reported inside the summary rather than fatal: the anchor population was read successfully,
        # so the main answer stands. Only the narrowing is unavailable, and it says so in its own row.
        # A git that RAISED is not this case; it reaches the guard in main.
        with contextlib.suppress(AttributeError, OSError, ValueError):
            sys.stderr.write(
                f"NOTE: git could not resolve {args.changed_since}...HEAD in {args.root}, so the "
                "changed-file narrowing is UNKNOWN rather than empty.\n"
            )

    print(
        "\n".join(
            summarise(
                outcomes,
                scorecard=args.scorecard,
                root=args.root,
                changed=changed,
                since=args.changed_since,
            )
        )
    )
    # Before the guard ends: a buffered stdout would otherwise fail at interpreter exit instead.
    sys.stdout.flush()

    if any(o.status in UNRESOLVED for o in outcomes) and args.strict:
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        return _measure(args)
    except Exception as exc:
        # BROAD for the reason the read boundary in _measure is: at least a missing or hung git, a
        # cited file that will not open and a console that cannot encode the report land here, and
        # each would otherwise be a traceback and exit 1, a finding nobody measured. A defect in
        # this module lands here too; see _refuse_unfinished.
        return _refuse_unfinished(exc)


def _flush_or_discard(stream: Any) -> None:
    # After a failed write the buffer still holds the text, and the interpreter's own flush at exit
    # would fail again and turn this exit code into 120. Pointing the descriptor at the null device
    # is the recipe in the Python docs for SIGPIPE. Not in main(): it would close an in-process
    # caller's stream.
    with contextlib.suppress(AttributeError, OSError, ValueError):
        try:
            stream.flush()
        except OSError:
            os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


if __name__ == "__main__":
    # Stdout stays strict on purpose: a report it cannot write is a refusal, never one with holes.
    exit_code = main()
    _flush_or_discard(sys.stdout)
    _flush_or_discard(sys.stderr)
    raise SystemExit(exit_code)
