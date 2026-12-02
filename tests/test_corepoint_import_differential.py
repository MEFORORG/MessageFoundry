# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Differential no-fail-open guard for the Corepoint importer's handle flow (BACKLOG #313 step 2).

Step 1 (on main at the time of writing) raises at a role-parsed ``MsgSend`` that does not provably
deliver ``msg``. Step 2 binds each message handle to a Python local and may turn such a raise into a
send, but only into a CORRECT one. Every review round of step 2 found a new shape in which the
generated handler sent a message Corepoint never sent, and most were introduced by the previous
round's repair. This guard exists so the next repair is checked against every shape at once rather
than against the one it was written for.

**How it works.** A small grammar generates action-list SHAPES: statements (clone, ``MsgCreate``,
field write, log, send, statements the import does not read, exits) inside constructs (If, ElseIf,
Else in five export spellings and with a disabled branch line, ChooseFrom, ForEach in several
spellings of what it binds, Loop, Try and Catch in three spellings, Block with a prose or a
statement label, an inlined or bare ``ActionListCall``, an unmodelled tag, a ``<Line>`` carrying a
nested list, ``@Disabled`` with a sure and an unsure value on a whole construct or on one branch
marker, and a branch marker with no construct), with role markup present, absent or mixed and with
hostile handle spellings. Each shape is rendered to XML and imported twice: by the head importer and
by the step 1 importer, vendored byte-for-byte from main at ``bca583f2a`` (blob ``b88e7152``) as
``tests/fixtures/corepoint/step1_corepoint_import.py.txt``. A vendored copy, not ``git show
origin/main``, because once step 2 merges ``origin/main`` IS the head, and the comparison would become
the head against itself; and because a CI checkout need not hold that ref. The vendored file is never
edited. The baseline the guard runs is that file plus the amendments made as it loads: the changes
the step 1 code path has gained on purpose since that tree, at least the four named here. The
step 1 path has gained at least one change no amendment models: the handle scan's arm for a
statement in markup the role layer does not read (BACKLOG #5556), which its unit tests cover and
no bound here does. The copy amendment
(BACKLOG #5823, ``_COPY_AMENDMENTS``) loads beneath every tree :func:`_load_step1` builds unless
it is passed ``copy=False``: an inline send of msg renders ``msg.copy()``.

**Three names for the trees.** *The file as vendored* is the pinned
bytes with no amendment at all; only ``test_the_copy_amendment_changes_only_the_send_line`` loads
it, with ``copy=False``. *The vendored tree* (``step1_vendored_tree``) is that file with the copy
amendment alone. Every other tree :func:`_load_step1` builds is the vendored tree plus amendments of
its own, at least ``step1_scan_skips`` (the fail-closed amendment's scan half), ``step1_unlabelled``
(the fail-closed amendment whole), ``step1_labelled`` (that and the label amendment), ``step1``
(all three in ``_STEP1_AMENDMENTS``, the baseline) and the control mutants. *Main*, in a bound,
is the tree that bound compares against: the tree it loads on the ``was`` side, whatever its
docstring calls it. A bound that compares two such trees is blind to the copy line's text, since
both carry it. Of the checks that load the head, one that compares its rendered text with a tree sees a head step 1 send that lost its copy, the
head-equals-baseline check wherever the gate is closed among them. One that reads only the shape
of the tree, or only whether a list raises, or that compares with ``step1_scan_skips`` by
execution, does not. Outside this file, at least the unit tests that assert ``msg.copy()`` see it,
test_a_step1_send_of_msg_is_not_changed_by_a_later_write among them.

The three amendment sets in ``_STEP1_AMENDMENTS`` load on top of the copy amendment. The
fail-closed amendment (BACKLOG #2526) loads first: it switches off live code main rendered from switched-off or misplaced source, and
``test_the_fail_closed_amendment_adds_no_live_code`` bounds it against the vendored tree. The label
amendment (BACKLOG #2632) loads on top of it, and
``test_the_amendment_changes_only_a_list_holding_a_statement_off_a_line`` bounds what that one may
change against the tree it loads onto (``step1_unlabelled``). That bound is one rule: the label
amendment's tree (``step1_labelled``), and the head wherever the gate is closed and it differs
from the baseline, are never QUIETER than that tree. No refusal goes, no marked ending goes, and
nothing it counted unmapped goes uncounted (:func:`_quieter`).
``test_no_raw_list_is_quieter_than_main`` asks the same of lists drawn with no grammar. The scan
amendment (BACKLOG #313 added items 1 and 2, ``_SCAN_313_AMENDMENTS``) loads last, onto
``step1_labelled``: the handle scan counts a ``MsgCreate`` into a handle as a foreign overwrite,
counts an overwrite of a handle under any spelling that differs only in case as an overwrite of
that handle, and holds nothing where it cannot name the tree
a copy or a ``MsgCreate`` replaces. It counts a markup-free ``MsgTreeCopy <source> to <handle>[/]``
as an overwrite of that handle from a source it does not read, and skips a copy the role layer
splits past two operands at one ``to`` into a node inside a handle, as main did. In a list holding
a markup-free send its subject is the one main's reading gives, and a send refused where nothing is held
names no cause. ``test_the_scan_amendment_is_never_quieter`` holds it to the
same never-quieter rule over the battery and the lists drawn with no grammar, on lists holding a
copy or a ``MsgCreate`` only.

**The invariant (the whole-list gate, ADR 0086).** For every shape, EITHER the head's generated
module and summary counts are step 1's byte for byte (the gate is closed), OR the guard's own
allow-list walker (:func:`_fully_understood`, written apart from the importer and never calling its
gate) finds every element of the list allow-listed AND every oracle check below passes (the gate is
open). The constructs above close the gate, so most of the battery is a byte-identity check; the
shapes drawn from the allow-list alone (:func:`_open_shapes`) open it, and one in four carries one
spoiler just off the allow-list to test its edge.

Each shape also carries its own ORACLE: an abstract interpreter over the shape (not over the XML)
that says, for every ``MsgSend``, which trees the export may send there, over every path, and in
both a case-sensitive and a case-insensitive reading of handle names (Corepoint's is unverified),
and which literals each tree held AT the send. Anything the oracle does not model makes every handle
unknown. Where the gate is open, the generated handlers are EXECUTED against one synthetic input,
and their source is read, and the guard asserts:

1. (i) the head never delivers where step 1 raises or filters unless the oracle proves the tree,
   and the delivered message carries no literal its tree did not hold at the send (a write after a
   send must not reach the message already sent);
2. (ii) the head never lifts a send out of a branch: no send line sits at a shallower indent than in
   step 1, and no send the oracle places in a branch runs on the all-placeholders-false path;
3. (iii) the head never delivers ``msg`` for a send of another handle, or of a tree the oracle
   proves is not the input;
4. every LIVE send line in the head is provable on every path: the oracle's tree set at that send is
   exactly one known tree, of the same kind as the local (``msg`` only for the input itself). This
   reaches the branches the executed path skips;
5. a local other than ``msg`` is bound, and sent, only at the handler's own level (the gate admits
   no construct, ADR 0086). Together with an execution that runs past every refusal (each ``raise
   NotImplementedError`` is read as a human deleting it), that puts every such send on the executed
   path, so (i) compares the tree it actually delivers, not only its kind.

All fixtures are synthetic. The shapes come from a fixed seed, so a failure is reproducible.
"""

from __future__ import annotations

import hashlib
import html
import random
import re
import sys
import types
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.snapshot import read_config_snapshot
from messagefoundry.config.wiring import Registry, _loading
from messagefoundry.parsing.message import Message
from messagefoundry_toolkit import corepoint_import as head

# --- the step 1 importer --------------------------------------------------------------------------

_STEP1_PATH = Path(__file__).parent / "fixtures" / "corepoint" / "step1_corepoint_import.py.txt"
# The git blob id of messagefoundry/corepoint_import.py at main bca583f2a, the last step 1 tree.
_STEP1_BLOB = "b88e7152853c36b0611422541ec922dafda55d97"


def _step1_bytes() -> bytes:
    # A Windows checkout may hold the fixture with CRLF; git stores it with LF.
    return _STEP1_PATH.read_bytes().replace(b"\r\n", b"\n")


# What the step 1 code path has gained since that tree, as ``(text the vendored file holds exactly
# once, what replaces it)``. The vendored file itself is never edited: its blob id stays pinned, and
# the baseline the guard runs is that file with these replacements made when it loads.
#
# BACKLOG #2632, the label amendment. A statement in the ``@Data`` of an element that is not a
# ``<Line>`` used to render as a label, as the text of a dead condition, as a live send, or not at
# all, while the handle scan counted its clone. The step 1 path now marks that statement as a counted
# TODO, never emits it as a write or a delivery, refuses a send in a Block's or a Call's ``@Data``,
# and holds no handle for the list. A list the gate declines takes that path, so "renders as step 1" has to mean this
# path, or the guard would fail on the repair itself. The rule is copied here as text, apart from
# the head, so a later change to the head's rule turns the guard red until someone amends this copy
# on purpose.
_LABEL_RULE = """\
_STATEMENT_VERBS = frozenset(
    {"itemappend", "itemclear", "itemcopy", "msgcreate", "msglog", "msgsend", "msgtreecopy"}
)
_LABEL_STATEMENT_WHY = (
    "not on a Line, so it may never have run; nothing is mapped and no role-marked handle here "
    "is taken to be msg"
)
_LABEL_SEND_REFUSAL = (
    "MsgSend is not on a Line, so it may never have run; nothing is mapped and no role-marked "
    "handle here is taken to be msg; the import refuses to send msg in its place"
)


@dataclass(frozen=True)
class LabelMarker(UnmappedAction):
    pass


@dataclass(frozen=True)
class _Demoted(Control):
    was: str = ""


def _label_statement(elem: Element) -> str:
    tag = _local(elem.tag).lower()
    if tag == "line":
        return ""
    data = _attr(elem, "Data")
    roles = parse_roles(data)
    verb = _statement_verb(roles, _split_verb(strip_markup(data))[0])
    lowered = verb.lower()
    kind = _CONTAINER_KIND_BY_TAG.get(tag)
    if kind is not None:
        rendered = _statement_kind(tag, verb)
        if rendered != "send" and rendered == _KIND_BY_VERB.get(lowered):
            return ""
    leads = next((token for token in roles if token.role not in _PROSE_ROLES), None)
    bare = kind == "block" or tag in _LIST_TAGS
    styled = bare and leads is not None and leads.role == "keyword" and _role_verb(roles)
    return verb if lowered in _STATEMENT_VERBS or styled else ""


def _label_marker(elem: Element) -> list[LabelMarker]:
    carried = _label_statement(elem)
    if not carried:
        return []
    statement = strip_markup(_attr(elem, "Data"))
    return [LabelMarker(carried, f"{_LABEL_STATEMENT_WHY}: {statement}")]


"""
_SOURCE_LABEL_DEF = "def _source_label(tag: str, verb: str) -> str:\n"
_SCAN_SKIP = (
    "        if not tokens:\n            continue  # markup-free: no handle roles to learn from\n"
)
_WRAPPER_FLATTEN = (
    "            steps.extend(_parse_list(child, subject, held, in_control, depth + 1))\n"
)
_SIBLING_PARSE = (
    "        produced = _parse_statement(child, subject, held, in_control, depth + 1)\n"
)
_SIBLING_KEPT = "            continue\n        steps.extend(produced)\n"
_BARE_MARKER = "and step.kind in _BRANCH_PARENT and not step.body:\n"
_BRANCH_BODY = "branches.append(replace(marker, body=tuple(steps[start:i])))\n"
_LAST_BRANCH_BODY = "branches.append(replace(marker, body=tuple(steps[start:])))\n"
_BRANCH_GROUP = "any(isinstance(s, Control) and s.kind == kind for s in body):\n"
_SEND_REFUSAL = '        refusal = _send_refusal(role_operands, held) if roles else ""\n'
_UNKNOWN_ARM = "    if tag.lower() not in _STATEMENT_TAGS:\n"
_UNKNOWN_RETURN = '        return [Control("unknown", tag, statement or note, body=tuple(body))]\n'
_BLOCK_RETURN = "return [Control(kind, source, statement or note or tag, body=tuple(body))]\n"
_CONSTRUCT_RETURN = "    return [Control(kind, source, detail, body=inner, branches=branches)]\n"
_LABEL_AMENDMENTS: tuple[tuple[str, str], ...] = (
    # The rule and its marker, just after ``_statement_kind``, which the rule calls.
    (_SOURCE_LABEL_DEF, _LABEL_RULE + _SOURCE_LABEL_DEF),
    # The scan: a list holding such a statement holds no handle at all.
    (
        _SCAN_SKIP,
        "        if _label_statement(elem):\n            return frozenset(), frozenset()\n"
        + _SCAN_SKIP,
    ),
    # The render, a ``<List>`` wrapper: the marker where the wrapper sits, ahead of its
    # flattened body.
    (_WRAPPER_FLATTEN, "            steps.extend(_label_marker(child))\n" + _WRAPPER_FLATTEN),
    # The adoption of a sibling branch never sees a marker, at any depth. Written apart from the
    # head, which holds the markers back from the list until a statement position follows them.
    # Here the markers are lifted off the end of the list, main's own adoption runs untouched on
    # what is left, and they go back after whatever it did.
    (
        _SIBLING_PARSE,
        _SIBLING_PARSE + "        lifted: list[Step] = []\n"
        "        while steps and isinstance(steps[-1], LabelMarker):\n"
        "            lifted.insert(0, steps.pop())\n",
    ),
    (
        _SIBLING_KEPT,
        "            steps.extend(lifted)\n"
        "            continue\n"
        "        steps.extend(lifted)\n"
        "        steps.extend(produced)\n",
    ),
    # The render, an unmodelled tag: the statement is named in the marker that tag already has.
    (_UNKNOWN_ARM, "    marker = _label_marker(elem)\n" + _UNKNOWN_ARM),
    (
        _UNKNOWN_RETURN,
        "        detail = marker[0].detail if marker else statement or note\n"
        '        return [Control("unknown", tag, detail, body=tuple(body))]\n'
        # A Call carrying a statement is a plain label, and no call: the label, its marker and
        # its body beneath. It remembers the kind it had.
        '    if marker and kind == "call":\n'
        '        return [_Demoted("block", tag, statement, body=(*marker, *body), was=kind)]\n',
    ),
    # A send in a Block's or a Call's ``@Data`` is never a delivery, and never a comment either.
    # It stays the send main made of it, in main's own send arm, and is always refused. So it
    # raises where main raised or delivered, its destination stays declared, and the handler
    # keeps the closing ``return`` main gave it. Written apart from the head, which chooses the
    # refusal in an ``if`` and an ``else``.
    (
        _SEND_REFUSAL,
        _SEND_REFUSAL + "        if marker:\n            refusal = _LABEL_SEND_REFUSAL\n",
    ),
    # The shape of the tree is main's. The branch-group test reads the kind a demoted label had.
    # And a branch marker holding nothing but label markers still opens its branch, and keeps
    # them. Written apart from the head, which asks one function for the kind and tests the
    # marker's body with ``all``.
    (_BRANCH_GROUP, _BRANCH_GROUP.replace("s.kind", 'getattr(s, "was", s.kind)')),
    (
        _BARE_MARKER,
        _BARE_MARKER.replace(
            "not step.body", "not [s for s in step.body if not isinstance(s, LabelMarker)]"
        ),
    ),
    (
        _BRANCH_BODY,
        _BRANCH_BODY.replace("tuple(steps[start:i])", "(*marker.body, *steps[start:i])"),
    ),
    (
        _LAST_BRANCH_BODY,
        _LAST_BRANCH_BODY.replace("tuple(steps[start:])", "(*marker.body, *steps[start:])"),
    ),
    # The render, a container: the marker ahead of its body, or ahead of the construct.
    (_BLOCK_RETURN, _BLOCK_RETURN.replace("body=tuple(body)", "body=(*marker, *body)")),
    (_CONSTRUCT_RETURN, _CONSTRUCT_RETURN.replace("[Control(", "[*marker, Control(")),
)

# BACKLOG #2526 and #2685, the second amendment, applied BEFORE the one above. A
# ``<List>``/``<Actions>`` wrapper carrying ``@Disabled`` was flattened, so the statements an
# operator switched off came back as live code, and the scan walked them to agree. It is still
# flattened, exactly as main flattened it, so every test of where a step lands sees what main saw,
# but for the look-back below, which reads the mark; each step it held is marked, and once the whole list is placed, the marked steps are switched
# off. The scan skips the wrapper. A step that runs nothing (a disabled one, a marked one, a line
# with no statement, a ``MsgLog``, an empty label) stands between no construct and the sibling
# branch written after it. And a branch left with no construct renders its body under a dead
# placeholder, where main ran it for every message. Written apart from the head: here the mark
# is a tuple field the steps carry, set on the steps the flatten appended to the list; the
# adoption looks back past the steps that run nothing, where the head holds them out of the list
# until a step that runs follows them; and the switch-off is one function over the finished
# list that returns each step's replacement and what to place after it.
_LIVE_SKIP = "        if _is_disabled(elem) and _local(elem.tag).lower() not in _LIST_TAGS:\n"
_WRAPPER_NOTE = "            # A doubly-wrapped list: flatten rather than lose the statements.\n"
_WRAPPER_DONE = "            continue\n        # EVERY other child is a statement position"
_PARSE_LIST_DEF = "def _parse_list(\n"
_ADOPTED_FROM_LAST = (
    "            and steps\n"
    "            and isinstance(steps[-1], Control)\n"
    "            and steps[-1].kind == _BRANCH_PARENT[produced[0].kind]\n"
    "        ):\n"
    "            previous = steps[-1]\n"
    "            steps[-1] = replace(previous, branches=(*previous.branches, produced[0]))\n"
)
_HANDLER_STEPS = "        steps = tuple(_container_steps(action_list, subject, held, False))\n"
# The mark, a field on each of the three step types: ``(wrapper tag, wrapper label, the
# wrapper's identity)``, or empty. And a field on a construct lifted out of its loop.
_ACTION_LAST = "    keywords: tuple[tuple[str, str], ...] = ()\n"
_UNMAPPED_LAST = "    source_class: str\n    detail: str\n"
_CONTROL_LAST = '    refusal: str = ""\n'
_MARK_FIELD = "    wrapped_off: tuple[object, ...] = ()\n"
_LIFTED_FIELD = "    lifted: bool = False\n"
# On a Try left with no Catch by a switched-off one, why; on a branch adopted across a step that
# runs nothing but is no label, ``True``.
_REFUSED_FIELDS = '    refused: str = ""\n    across: bool = False\n    unrun: bool = False\n'
_COUNT_ARM = "                if _renders_as_branch(step.kind, branch.kind):\n"
_ARM_NOTE = "        note = _comment_text(branch.detail)\n"
_LAST_ELSE = (
    '                f"message. Write the If condition, then restore `else:`."\n            )\n'
)
_NO_HANDLER = (
    "        if not handlers:\n"
    '            out.append(f"{pad}except Exception:  # TODO: Corepoint Try with no Catch'
    ' — hand-finish")\n'
)
_GUARD_LINE = (
    "            out.append(\n"
    '                f"{pad}except NotImplementedError:  # a refused MsgSend above — never caught"\n'
    "            )\n"
)
_REFUSED_TEST = "    return _any_live_send(steps, lambda send: bool(send.refusal))\n"
_GENERATE_EACH = "            out.extend(_generate_control(step, indent, in_loop=in_loop))\n"
_COUNT_BREAK = '                and (step.kind != "break" or in_loop)\n'
_COUNT_BODY = "                (step.body, in_loop or is_loop),\n"
_COUNT_BRANCHES = "                *((b.body, in_loop and not is_loop) for b in step.branches),\n"
_LOOK_BACK = """\
_OPENS = {"if", "try", "case", "choosefrom"}


def _chained(step: Step) -> bool:
    if not isinstance(step, Control):
        return False
    # A disabled statement carries the kind it would have had in ``args`` (amended below).
    name = (step.args or ("",))[0] if step.kind == "disabled" else step.kind
    return name in _OPENS or any(_chained(s) for s in (*step.body, *step.branches))


def _label(step: Step) -> bool:
    # The label amendment's marker, a subclass, when that amendment is loaded too.
    return isinstance(step, UnmappedAction) and type(step) is not UnmappedAction


def _bare(step: Step) -> bool:
    # Main's own test of a marker that opens its branch, with label markers read as nothing.
    return (
        isinstance(step, Control)
        and step.kind in _BRANCH_PARENT
        and not [s for s in step.body if not _label(s)]
    )


def _off(step: Step) -> bool:
    if step.wrapped_off:
        # Commented out, unless it holds a construct that may own the branch after it, or is a
        # bare marker, which stands where main had it and opens its branch.
        return not _chained(step) and not _bare(step)
    if isinstance(step, Control):
        if step.kind == "disabled":
            return not _chained(step)
        # A label over nothing that runs. The label amendment's demoted call keeps its kind.
        return (
            step.kind == "block"
            and not getattr(step, "was", "")
            and not [s for s in step.body if not _off(s)]
        )
    if not isinstance(step, UnmappedAction):
        return False
    return (
        _label(step)
        or step.source_class.lower() == "msglog"
        or step.detail == f"<{step.source_class}> carries no statement to translate"
    )


def _construct_at(steps: list[Step], marker: Control) -> int:
    at = len(steps) - 1
    # A marker holding nothing but label markers takes the steps after it in its own
    # construct's list, a branch with branches of its own stays the orphan main left, and a
    # Catch would give its Try a handler main's did not have. Each looks back past label markers
    # alone.
    plain = not marker.branches and not _bare(marker) and marker.kind != "except"
    skip = _off if plain else _label
    while at >= 0 and skip(steps[at]):
        at -= 1
    return at


def _wrapped(step: Step, mark: tuple[object, ...]) -> Step:
    if isinstance(step, Control):
        return replace(
            step,
            wrapped_off=mark,
            body=tuple(_wrapped(s, mark) for s in step.body),
            branches=tuple(_wrapped(b, mark) for b in step.branches),
        )
    return replace(step, wrapped_off=mark)


def _main_inlined(step: Control, branch: Control) -> bool:
    # A branch of this construct main ran at the construct's own level: one it could not render
    # as an arm, and one it orphaned where this tree adopts it across a step.
    return branch.across or not (
        step.kind in ("if", "case") or (step.kind == "try" and branch.kind == "except")
    )


def _turned_off(step: Step, top: bool = True) -> tuple[Step, list[Step]]:
    # ``step`` with what the operator switched off taken out of the code, and the orphans to
    # place after it. A branch whose marker was switched off, or adopted by a construct that
    # was, has nothing to continue; in a Try, neither has any Catch after a switched-off one.
    # ``top`` is False under a branch, whose own branches main rendered nowhere.
    if not isinstance(step, Control) or step.kind == "disabled":
        return step, []
    if step.wrapped_off:
        whose = "its " + step.source_verb + " is in a @Disabled " + step.wrapped_off[0]
        after: list[Step] = []
        for b in step.branches:
            if not b.wrapped_off:
                after.extend(_orphaned(b, whose, top and _main_inlined(step, b)))
        return replace(step, branches=tuple(b for b in step.branches if b.wrapped_off)), after
    kept: list[Control] = []
    after = []
    shut = refused = ""
    for b in step.branches:
        if b.wrapped_off:
            said = "its marker is in a @Disabled " + b.wrapped_off[0]
            after.extend(_orphaned(b, said, top and _main_inlined(step, b)))
            if step.kind == "try" and b.kind == "except" and not shut:
                shut = "a {} before it on this {} is in a @Disabled {}".format(
                    b.source_verb, step.source_verb, b.wrapped_off[0]
                )
                if all(k.kind != "except" for k in kept):
                    refused = "its {} is in a @Disabled {}".format(b.source_verb, b.wrapped_off[0])
            continue
        if shut:
            after.extend(_orphaned(b, shut, top and _main_inlined(step, b)))
            continue
        b, below = _turned_off(b, False)
        kept.append(replace(b, unrun=not (top and _main_inlined(step, b))))
        after.extend(below)
    if step.kind in _LOOP_KINDS:
        # Lifted out of its loop: a LoopExit in it named that loop, not one around it.
        after = [replace(s, lifted=True) if isinstance(s, Control) else s for s in after]
    return replace(step, body=_off_list(step.body), branches=tuple(kept), refused=refused), after


def _refused_try(steps: tuple[Step, ...]) -> bool:
    # A live Try left raising a refusal (above), at any depth.
    for step in steps:
        if isinstance(step, Control) and step.kind != "disabled":
            if step.refused or _refused_try(step.body):
                return True
            if any(_refused_try(b.body) for b in step.branches):
                return True
    return False


def _unbranch(steps: tuple[Step, ...]) -> tuple[Step, ...]:
    # A branch's own branches go to the end of its body, where each is an orphan. In a
    # disabled subtree too, whose preview would drop them.
    out: list[Step] = []
    for step in steps:
        if isinstance(step, Control):
            arms = []
            for b in step.branches:
                said = "a branch of the " + b.source_verb + " it is written in, "
                said += "which no construct continues"
                strays = [
                    replace(c, detail="; ".join(filter(None, (said, c.detail))))
                    for c in b.branches
                ]
                arms.append(replace(b, body=_unbranch((*b.body, *strays)), branches=()))
            step = replace(step, body=_unbranch(step.body), branches=tuple(arms))
        out.append(step)
    return tuple(out)


def _all_wrapped(step: Step) -> bool:
    if not step.wrapped_off:
        return False
    if not isinstance(step, Control):
        return True
    return all(_all_wrapped(s) for s in step.body) and all(map(_all_wrapped, step.branches))


def _orphaned(branch: Control, why: str, inlined: bool) -> list[Step]:
    # ``inlined`` is whether main ran this branch's body live; if not, it refuses nothing here.
    if _all_wrapped(branch):
        return [branch]
    note = why + "; " + branch.detail if branch.detail else why
    head, after = _turned_off(
        replace(branch, wrapped_off=(), detail=note, unrun=not inlined), False
    )
    return [head, *after]


def _refusals_main_reached(steps: tuple[Step, ...]) -> Iterator[Control]:
    # Each refused send on the path main ran, in source order: not under a dead condition or a
    # loop, and not in an arm. Nested orphans and strays main inlined are on that path.
    for step in steps:
        if not isinstance(step, Control) or step.kind == "disabled" or step.unrun:
            continue
        if step.kind == "send" and step.refusal:
            yield step
        if step.kind not in ("if", "for", "while", "send", "clone", "create", "break", "exit"):
            yield from _refusals_main_reached(step.body)
        for arm in step.branches:
            if _main_inlined(step, arm) and not arm.unrun:
                yield from _refusals_main_reached(arm.body)


def _kept_raise(ctrl: Control, pad: str) -> list[str]:
    # A dead branch whose body main ran live keeps that body's refusal live, at its own position.
    # An orphan stands alone; an adopted arm has no line of its own, so it follows its chain.
    if ctrl.kind in _BRANCH_PARENT:
        dead = [ctrl]
    elif ctrl.kind in ("if", "case"):
        dead = [arm for arm in ctrl.branches if arm.across]
    else:
        dead = []
    out = []
    for arm in dead:
        for send in _refusals_main_reached((arm,)):
            to = "to " + json.loads(send.args[0]) if send.args else "(no destination named)"
            said = "Corepoint import: " + send.source_verb + " " + to + ": " + send.refusal
            out.append(
                pad + "# TODO: Corepoint " + arm.source_verb + " never runs, but its "
                + send.source_verb + " " + _comment_text(to)
                + " is refused, so the handler stops here — hand-finish"
            )
            out.append(pad + "raise NotImplementedError(" + _lit(said) + ")")
    return out


def _off_list(steps: list[Step] | tuple[Step, ...]) -> tuple[Step, ...]:
    flat: list[Step] = []
    for step in steps:
        head, after = _turned_off(step)
        flat.append(head)
        flat.extend(after)
    # Each run of steps marked from one wrapper is one disabled step, as a disabled statement is.
    out: list[Step] = []
    i = 0
    while i < len(flat):
        mark = flat[i].wrapped_off
        j = i + 1
        while mark and j < len(flat) and flat[j].wrapped_off == mark:
            j += 1
        if mark:
            out.append(Control("disabled", mark[0], mark[1], body=tuple(flat[i:j])))
        else:
            out.append(flat[i])
        i = j
    return tuple(out)


"""
_ORPHAN_INLINE = (
    '    out = [f"{pad}# TODO: Corepoint {ctrl.source_verb} with no enclosing construct{suffix}"]\n'
    "    out.extend(_generate_steps(ctrl.body, indent, in_loop=in_loop))\n"
)
_SCAN_SKIP_PAIR = (_LIVE_SKIP, "        if _is_disabled(elem):\n")
_DISABLED_RETURN_STEP = '        return [Control("disabled", source, label, body=tuple(body))]\n'
_STRAY_TAIL = "    out.extend(_stray_branches(ctrl, indent, in_loop=in_loop))\n"
_FAIL_CLOSED_AMENDMENTS: tuple[tuple[str, str], ...] = (
    _SCAN_SKIP_PAIR,
    (_ACTION_LAST, _ACTION_LAST + _MARK_FIELD),
    (_UNMAPPED_LAST, _UNMAPPED_LAST + _MARK_FIELD),
    (_CONTROL_LAST, _CONTROL_LAST + _MARK_FIELD + _LIFTED_FIELD + _REFUSED_FIELDS),
    # A construct lifted out of its loop renders and counts outside every loop.
    (
        _GENERATE_EACH,
        _GENERATE_EACH.replace("in_loop=in_loop)", "in_loop=in_loop and not step.lifted)"),
    ),
    (_COUNT_BREAK, _COUNT_BREAK.replace("or in_loop)", "or in_loop and not step.lifted)")),
    (_COUNT_BODY, _COUNT_BODY.replace("(in_loop or", "(in_loop and not step.lifted or")),
    (
        _COUNT_BRANCHES,
        _COUNT_BRANCHES.replace(
            "in_loop and not is_loop", "in_loop and not step.lifted and not is_loop"
        ),
    ),
    # A disabled statement keeps the kind it would have had, for the look-back below.
    (
        _DISABLED_RETURN_STEP,
        '        return [Control("disabled", source, label, args=(kind or "",), '
        "body=tuple(body))]\n",
    ),
    # An orphan's own branches render inside its dead placeholder.
    (
        _STRAY_TAIL,
        "    deeper = 1 if ctrl.kind in _BRANCH_PARENT else 0\n"
        "    out.extend(_stray_branches(ctrl, indent + deeper, in_loop=in_loop))\n"
        '    out.extend(_kept_raise(ctrl, "    " * indent))\n',
    ),
    # BACKLOG #2685: a branch with no construct renders its body under a dead placeholder.
    (
        _ORPHAN_INLINE,
        "    never = (\n"
        '        f" with no enclosing construct, so this branch never runs{suffix}"\n'
        "    )\n"
        '    out = [f"{pad}if False:  # TODO: Corepoint {ctrl.source_verb}{never}"]\n'
        "    out.extend(_block_body(ctrl.body, indent + 1, in_loop=in_loop))\n",
    ),
    # A disabled wrapper is flattened as before, and what it appended to the list is marked.
    (
        _WRAPPER_NOTE,
        _WRAPPER_NOTE + "            first = len(steps)\n",
    ),
    (
        _WRAPPER_DONE,
        "            if _is_disabled(child):\n"
        '                said = strip_markup(_attr(child, "Data")) or strip_markup(\n'
        '                    _attr(child, "Comment")\n'
        "                )\n"
        "                mark = (_local(child.tag), said or _local(child.tag), id(child))\n"
        "                steps[first:] = [_wrapped(s, mark) for s in steps[first:]]\n"
        + _WRAPPER_DONE,
    ),
    (_PARSE_LIST_DEF, _LOOK_BACK + _PARSE_LIST_DEF),
    (
        _ADOPTED_FROM_LAST,
        "            and (at := _construct_at(steps, produced[0])) >= 0\n"
        "            and isinstance(steps[at], Control)\n"
        "            and steps[at].kind == _BRANCH_PARENT[produced[0].kind]\n"
        "        ):\n"
        "            previous = steps[at]\n"
        # Taken across a step that runs nothing but is no label: main orphaned it, and counted
        # it unmapped. The count still does, and the arm says why.
        "            arm = produced[0]\n"
        "            if [s for s in steps[at + 1 :] if not _label(s)]:\n"
        "                arm = replace(arm, across=True)\n"
        "            steps[at] = replace(previous, branches=(*previous.branches, arm))\n",
    ),
    (_COUNT_ARM, _COUNT_ARM.replace("branch.kind):", "branch.kind) and not branch.across:")),
    (
        _ARM_NOTE,
        _ARM_NOTE
        + "        if branch.across:\n"
        + "            said = 'a step stands between it and its ' + ctrl.source_verb\n"
        + "            note = '; '.join(filter(None, (said, note)))\n",
    ),
    (
        _LAST_ELSE,
        _LAST_ELSE.replace(
            "\n            )",
            "\n                + (_hint(note) if branch.across else '')\n            )",
        ),
    ),
    # A Try a switched-off Catch left with none raises a refusal, which every Try around it
    # re-raises past its handlers: main's Catch caught that raise, so none around it ran.
    (
        _NO_HANDLER,
        "        if not handlers and ctrl.refused:\n"
        "            message = _lit('Corepoint import: ' + ctrl.source_verb + ': ' + ctrl.refused)\n"
        "            out.append(\n"
        "                pad + 'except Exception:  # TODO: Corepoint ' + ctrl.source_verb\n"
        "                + _hint(_comment_text(ctrl.refused) + ', so a raise here is refused')\n"
        "            )\n"
        "            out.append(pad + '    raise NotImplementedError(' + message + ')')\n"
        "        el" + _NO_HANDLER.lstrip(),
    ),
    (
        _GUARD_LINE,
        "            why = 'MsgSend' if _any_live_send(ctrl.body, lambda s: bool(s.refusal)) "
        "else 'Catch'\n" + _GUARD_LINE.replace("refused MsgSend above", "refused {why} above"),
    ),
    (_REFUSED_TEST, _REFUSED_TEST.replace("    return ", "    return _refused_try(steps) or ")),
    # Once the whole list is placed, what was marked is switched off, and a branch of a branch,
    # which no chain renders, is an orphan at the end of the branch it was written in.
    (_HANDLER_STEPS, _HANDLER_STEPS.replace("tuple(", "_unbranch(_off_list(").replace("\n", ")\n")),
)
# BACKLOG #5823: a live step 1 send of msg renders ``msg.copy()`` (the head's reason is at its
# render site). It changes the text of that one rendered line and nothing else in the render or
# the counts. The module docstring says why every tree carries it.
_SEND_OF_MSG = (
    '        return [f"{pad}sends.append(Send({ctrl.args[0]}, msg))  '
    '# Corepoint {ctrl.source_verb}"]\n'
)
_COPY_AMENDMENTS: tuple[tuple[str, str], ...] = (
    (_SEND_OF_MSG, _SEND_OF_MSG.replace(", msg))", ", msg.copy()))")),
)
# BACKLOG #313 added items 1 and 2: the scan counts a MsgCreate into a handle as a foreign
# overwrite of it, and holds nothing where it cannot name the tree a copy or a MsgCreate replaces.
_SCAN_COPY = (
    '        elif verb.lower() == "msgtreecopy" and len(operands) == 2:\n'
    "            src, dst = (_whole_tree(o) for o in operands)\n"
    "            if dst:\n"
    '                # A source that is not a whole tree ("") overwrites ``dst`` with something'
    " foreign.\n"
    "                root_copies.append((src, dst))\n"
)
_SCAN_FOREIGN_INPUT = (
    "        foreign = {dst for src, dst in root_copies if src not in same}\n"
    "        if source in foreign:\n"
    "            return frozenset(), frozenset()\n"
    "        kept = [(s, d) for s, d in root_copies if s not in foreign and d not in foreign]\n"
)
_SCAN_ROOT_COPIES = (
    "    root_copies: list[tuple[str, str]] = []  # (source handle, destination handle)\n"
)
_SCAN_ONE_INPUT = (
    "    if len(inputs) != 1:\n"
    "        return frozenset(), frozenset()\n"
    "    source = next(iter(inputs))\n"
)
_REFUSAL_NOT_HELD = (
    '            f"MsgSend delivers {handle}, and no handle in this action-list is known to be msg'
    ' (it "\n'
    '            f"has no single input handle, or another tree overwrites its input); {refuse}"\n'
)
_SCAN_DEF = "def _message_handles(action_list: Element) -> tuple[frozenset[str], frozenset[str]]:\n"
_SCAN_313_AMENDMENTS: tuple[tuple[str, str], ...] = (
    # What only #313 counts is kept apart. Beside a markup-free send, which ``held`` does not
    # gate, the subject is the one main's reading gives (``narrow`` false), so no write that send
    # carries goes unmapped; ``held``, which gates the role-parsed sends, keeps the #313 rules.
    (
        _SCAN_DEF,
        "def _message_handles(\n"
        "    action_list: Element, narrow: bool = True, split: bool = True\n"
        ") -> tuple[frozenset[str], frozenset[str]]:\n",
    ),
    (
        _SCAN_ROOT_COPIES,
        _SCAN_ROOT_COPIES + "    created: list[tuple[str, str]] = []\n"
        "    unnamed = False\n"
        "    flat_send = False\n",
    ),
    (
        _SCAN_ONE_INPUT,
        "    if len(inputs) != 1:\n"
        "        return frozenset(), frozenset()\n"
        "    if narrow and split and flat_send:\n"
        "        main_subject = _message_handles(action_list, False)[0]\n"
        "        return main_subject, _message_handles(action_list, True, False)[1]\n"
        "    if narrow and unnamed:\n"
        "        return frozenset(), frozenset()\n"
        "    if narrow:\n"
        "        root_copies.extend(created)\n"
        "    source = next(iter(inputs))\n",
    ),
    # A markup-free copy or MsgCreate names no tree the scan knows, except a markup-free
    # ``MsgTreeCopy <source> to <handle>[/]``, which overwrites that handle from a source not read.
    # A copy in markup the role layer does not read holds nothing, as the head's arm for it does.
    (
        _SCAN_SKIP,
        "        if not tokens:\n"
        '            flat = strip_markup(data) if data else ""\n'
        '            lowered = _split_verb(flat)[0].lower() if flat else ""\n'
        "            plain = flat == data.strip()\n"
        '            if lowered in ("msgtreecopy", "msgcreate"):\n'
        '                if not plain and lowered == "msgtreecopy":\n'
        "                    return frozenset(), frozenset()\n"
        "                parts = tokenize_statement(flat)\n"
        "                if (\n"
        "                    plain\n"
        "                    and len(parts) == 4\n"
        '                    and parts[0].lower() == "msgtreecopy"\n'
        '                    and parts[2].lower() == "to"\n'
        '                    and re.fullmatch(r"%[A-Za-z][A-Za-z0-9_]{0,39}",'
        ' parts[3].removesuffix("/"), re.ASCII)\n'
        "                ):\n"
        '                    dst = parts[3].removesuffix("/")\n'
        '                    created += [("", dst), ("", dst + "/")]\n'
        "                else:\n"
        "                    unnamed = True\n"
        "            elif (\n"
        "                plain\n"
        '                and _local(elem.tag).lower() == "line"\n'
        '                and _statement_kind("line", lowered) == "send"\n'
        "                and _send_args(_split_verb(flat)[1])\n"
        "            ):\n"
        "                flat_send = True\n"
        "            continue\n",
    ),
    # A copy without two operands names no tree it replaces, except one that splits at a single
    # ``to`` into a node inside a handle (an indexed ``%OUT/OBX[$i]``), which replaces none.
    (
        _SCAN_COPY,
        '        elif verb.lower() == "msgtreecopy":\n'
        "            if len(operands) != 2:\n"
        "                cuts = [\n"
        "                    i\n"
        "                    for i, t in enumerate(tokens)\n"
        '                    if (t.role == "text" and t.text.strip())\n'
        '                    or (t.role == "keyword" and t.text.strip().lower() == "to")\n'
        "                ]\n"
        '                if len(cuts) != 1 or tokens[cuts[0]].text.strip().lower() != "to":\n'
        "                    unnamed = True\n"
        "                    continue\n"
        "                head_ops = _operands_from_roles(tokens[: cuts[0]])\n"
        "                tail_ops = _operands_from_roles(tokens[cuts[0] + 1 :])\n"
        "                if not (\n"
        "                    head_ops\n"
        "                    and tail_ops\n"
        '                    and tail_ops[0].kind == "path"\n'
        "                    and tail_ops[0].handle\n"
        '                    and not _is_root_path(tail_ops[0].text.split("[", 1)[0])\n'
        "                    and not any(o.handle for o in tail_ops[1:])\n"
        "                ):\n"
        "                    unnamed = True\n"
        "                continue\n"
        "            src, dst = (_whole_tree(o) for o in operands)\n"
        "            if dst:\n"
        "                root_copies.append((src, dst))\n"
        '            elif operands[1].kind == "path" and not operands[1].handle:\n'
        "                unnamed = True\n"
        '        elif verb.lower() == "msgcreate":\n'
        '            dst = _whole_tree(operands[0]) if operands else ""\n'
        "            if not dst:\n"
        "                unnamed = True\n"
        "            else:\n"
        '                created.append(("", dst))\n',
    ),
    # A handle overwritten under a spelling that differs only in case is overwritten, except in
    # main's reading.
    (
        _SCAN_FOREIGN_INPUT,
        "        key = str.casefold if narrow else (lambda h: h)\n"
        "        foreign = {key(dst) for src, dst in root_copies if src not in same}\n"
        "        if key(source) in foreign:\n"
        "            return frozenset(), frozenset()\n"
        "        kept = [(s, d) for s, d in root_copies if key(s) not in foreign and key(d) not in foreign]\n",
    ),
    # A send refused where nothing is held names no cause: the scan also holds nothing where it
    # cannot name the tree a copy or a MsgCreate replaces.
    (
        _REFUSAL_NOT_HELD,
        '            f"MsgSend delivers {handle}, and no handle in this action-list is known to be msg;'
        ' {refuse}"\n',
    ),
)
#: The amendments the #313 scan amendment loads onto, in the order they load.
_PRE_313_AMENDMENTS = (*_FAIL_CLOSED_AMENDMENTS, *_LABEL_AMENDMENTS)
#: Every amendment the baseline carries on top of the copy amendment, in the order it loads them.
_STEP1_AMENDMENTS = (*_PRE_313_AMENDMENTS, *_SCAN_313_AMENDMENTS)


def _load_step1(name: str, amendments: tuple[tuple[str, str], ...], *, copy: bool = True) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    source = _step1_bytes().decode("utf-8")
    for found, replacement in (*(_COPY_AMENDMENTS if copy else ()), *amendments):
        # Exactly once, so an amendment can neither miss nor land somewhere it was not meant to.
        assert source.count(found) == 1, f"the vendored step 1 file holds {found!r} other than once"
        source = source.replace(found, replacement)
    module = types.ModuleType(name)
    # dataclasses resolve string annotations through sys.modules, so register before running it.
    sys.modules[name] = module
    # An amended source is compiled under its own name: a traceback must not quote the vendored
    # file's lines for code that sits at other lines once amended.
    filename = f"<{_STEP1_PATH.name} amended>" if copy or amendments else str(_STEP1_PATH)
    exec(compile(source, filename, "exec"), module.__dict__)
    return module


#: The baseline: the step 1 code path as it stands, which a gate-declined list must match.
step1: Any = _load_step1("_mefor_corepoint_import_step1", _STEP1_AMENDMENTS)
#: The tree the #313 scan amendment loads onto, and the label amendment's amended side in its bound.
step1_labelled: Any = _load_step1("_mefor_corepoint_import_step1_labelled", _PRE_313_AMENDMENTS)
#: The vendored tree: the file as vendored with the copy amendment (BACKLOG #5823) alone.
step1_vendored_tree: Any = _load_step1("_mefor_corepoint_import_step1_vendored_tree", ())
#: The tree the label amendment (BACKLOG #2632) is bounded against: the vendored tree with the
#: amendments that load before it. The fail-closed amendment's bound reads it too, as its amended side.
step1_unlabelled: Any = _load_step1(
    "_mefor_corepoint_import_step1_unlabelled", _FAIL_CLOSED_AMENDMENTS
)


def test_the_copy_amendment_changes_only_the_send_line() -> None:
    """The bound on the copy amendment (BACKLOG #5823), which every other tree loads beneath it.
    Against the file with no amendment at all, over the battery and the raw lists, it changes
    nothing but ``Send(<dest>, msg))`` to ``Send(<dest>, msg.copy()))``, and no summary count."""
    bare = _load_step1("_mefor_corepoint_import_step1_bare", (), copy=False)
    copied = 0
    xmls = [_render(s.nodes, s.inp) for s in _SHAPES] + [xml for _, xml in _RAW_LISTS]
    for xml in xmls:
        was, now = _generate(bare, xml), _generate(step1_vendored_tree, xml)
        assert now[1] == was[1], xml
        assert now[0].replace(", msg.copy()))", ", msg))") == was[0], xml
        copied += now[0] != was[0]
    # The control: the amendment reaches lists in number, so the equality above is not vacuous.
    assert copied >= 1000, copied


def test_the_step1_fixture_is_mains_step1_importer_byte_for_byte() -> None:
    """The baseline is only a baseline if nobody edited it. Its git blob id is pinned."""
    data = _step1_bytes()
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
    assert blob == _STEP1_BLOB


# --- the shape grammar ----------------------------------------------------------------------------


@dataclass(frozen=True)
class H:
    """A handle reference: its spelling, and the span class (``""``: input-handle for the input's
    exact spelling, other-handle for anything else)."""

    name: str
    cls: str = ""


@dataclass(frozen=True)
class Clone:
    src: H
    dst: H
    uid: int
    markup: bool = True


@dataclass(frozen=True)
class Create:
    h: H
    k: int
    good: bool = True
    markup: bool = True


@dataclass(frozen=True)
class Write:
    h: H
    lit: str
    path: str = "/PID-8"
    markup: bool = True
    verb: str = "ItemCopy"  # ItemCopy | ItemAppend | ItemClear (which ignores ``lit``)


@dataclass(frozen=True)
class Log:
    h: H
    markup: bool = True


@dataclass(frozen=True)
class SendS:
    h: H
    dest: str
    markup: bool = True


@dataclass(frozen=True)
class Unread:
    """A statement the oracle does not model: every handle is unknown after it."""

    kind: str  # "merge" | "var" | "worded"
    a: H
    b: H
    markup: bool = True


@dataclass(frozen=True)
class Exit:
    verb: str = "ActionListExit"


@dataclass(frozen=True)
class LoopExit:
    pass


@dataclass(frozen=True)
class Raw:
    """A verbatim element, for the fixed seeds. ``havoc``: every handle is unknown after it."""

    xml: str
    havoc: bool = True


Arm = tuple[str, "H | None", "tuple[Node, ...]"]


@dataclass(frozen=True)
class If:
    arms: tuple[Arm, ...]
    form: str = "inbody"  # inbody | wrapper | wrapper-bare | lines | sibling
    # The index of an arm whose own line carries @Disabled="1" (-1: none). Not for "inbody", where
    # the first arm's line is the construct itself.
    off_arm: int = -1


@dataclass(frozen=True)
class Case:
    pre: tuple[Node, ...]
    arms: tuple[tuple[Node, ...], ...]


@dataclass(frozen=True)
class Each:
    body: tuple[Node, ...]
    over: H | None = None
    form: str = "elem"  # elem | line


@dataclass(frozen=True)
class Loop:
    body: tuple[Node, ...]


@dataclass(frozen=True)
class Try:
    body: tuple[Node, ...]
    catches: tuple[tuple[Node, ...], ...]
    into: H | None = None
    form: str = "inbody"  # inbody | wrapper | sibling


@dataclass(frozen=True)
class Block:
    body: tuple[Node, ...]
    # A label that is itself a writing statement (the pre-existing label defect): havoc first.
    label: str = "Section"
    havoc: bool = False


@dataclass(frozen=True)
class Call:
    body: tuple[Node, ...]
    passing: str = ""
    inlined: bool = True


@dataclass(frozen=True)
class Unknown:
    body: tuple[Node, ...]


@dataclass(frozen=True)
class Off:
    node: Node
    value: str = "1"


@dataclass(frozen=True)
class Orphan:
    """A branch marker with no construct to continue (or one carrying ``@Disabled``, which no
    construct can continue either); what follows it may or may not run."""

    kind: str
    body: tuple[Node, ...]
    disabled: str = ""


@dataclass(frozen=True)
class FlatOpen:
    """A construct line that owns nothing, then its would-be body as siblings, then ``EndIf``: the
    flat form some exporter may write. Whether the siblings are conditional is not known."""

    body: tuple[Node, ...]


@dataclass(frozen=True)
class OffList:
    """A ``<List>`` wrapper carrying ``@Disabled``: whether its statements run is not known."""

    body: tuple[Node, ...]


@dataclass(frozen=True)
class Nested:
    """A ``<Line>`` whose verb is no construct, carrying a nested list: an unmodelled construct."""

    body: tuple[Node, ...]
    verb: str = "Otherwise"


Node = (
    Clone
    | Create
    | Write
    | Log
    | SendS
    | Unread
    | Exit
    | LoopExit
    | Raw
    | If
    | Case
    | Each
    | Loop
    | Try
    | Block
    | Call
    | Unknown
    | Off
    | Orphan
    | Nested
    | FlatOpen
    | OffList
)


@dataclass(frozen=True)
class Shape:
    name: str
    inp: str
    nodes: tuple[Node, ...]


# --- rendering a shape to XML ---------------------------------------------------------------------


def _esc(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("\n", "&#10;")
    )


def _span(cls: str, text: str) -> str:
    return f"<span class='{cls}'>{text}</span>"


def _kw(text: str) -> str:
    return _span("keyword", text)


def _hs(h: H, inp: str) -> str:
    return _span(h.cls or ("input-handle" if h.name == inp else "other-handle"), h.name)


def _lit(text: str) -> str:
    return _span("literal", f'"{text}"')


def _line(data: str, children: str | None = None, disabled: str = "") -> str:
    dis = f' Disabled="{_esc(disabled)}"' if disabled else ""
    if children is None:
        return f'<Line Data="{_esc(data)}"{dis}/>'
    return f'<Line Data="{_esc(data)}"{dis}><List>{children}</List></Line>'


def _leaf_data(node: Node, inp: str) -> str | None:
    """The @Data of a leaf statement, or None for a construct."""
    match node:
        case Clone(src, dst, _, markup):
            if markup:
                return (
                    f"{_kw('MsgTreeCopy')} {_hs(src, inp)}{_span('path', '/')} to "
                    f"{_hs(dst, inp)}{_span('path', '/')}"
                )
            return f"MsgTreeCopy {src.name}/ to {dst.name}/"
        case Create(h, k, good, markup):
            kind = f"ADT^A{k:02d}"
            if markup:
                tail = f" version {_lit('2.5.1')}" if good else ""
                return f"{_kw('MsgCreate')} {_hs(h, inp)} as {_lit(kind)}{tail}"
            return f'MsgCreate {h.name} as "{kind}"' + (' version "2.5.1"' if good else "")
        case Write(h, lit, path, markup, verb):
            if verb == "ItemClear":
                if markup:
                    return f"{_kw(verb)} {_hs(h, inp)}{_span('path', path)}"
                return f"{verb} {h.name}{path}"
            if markup:
                return f"{_kw(verb)} {_lit(lit)} to {_hs(h, inp)}{_span('path', path)}"
            return f'{verb} "{lit}" to {h.name}{path}'
        case Log(h, markup):
            return f"{_kw('MsgLog')} {_hs(h, inp)}" if markup else f"MsgLog {h.name}"
        case SendS(h, dest, markup):
            if markup:
                return f"{_kw('MsgSend')} {_hs(h, inp)} to connection {_lit(dest)}"
            return f'MsgSend {h.name} to connection "{dest}"'
        case Unread(kind, a, b, markup):
            if kind == "var":
                if markup:
                    return f"{_span('variable', '$X')} = {_hs(a, inp)}{_span('path', '/PID-8')}"
                return f"$X = {a.name}/PID-8"
            verb = "MsgTreeMerge" if kind == "merge" else "MsgTreeCopy"
            extra = " append" if kind == "worded" else ""
            if markup:
                return (
                    f"{_kw(verb)} {_hs(a, inp)}{_span('path', '/')} to {_hs(b, inp)}"
                    f"{_span('path', '/')}{_kw(extra.strip()) if extra else ''}"
                )
            return f"{verb} {a.name}/ to {b.name}/{extra}"
        case Exit(verb):
            return verb
        case LoopExit():
            return "LoopExit"
        case _:
            return None


def _cond(kind: str, h: H | None, inp: str) -> str:
    if kind == "Else":
        return "Else"
    if h is None:
        return f'{kind} (x = "1")'
    if h.cls == "plain":  # a markup-free condition naming a whole handle
        return f"{kind} {h.name} exists"
    return f"{_kw(kind)} {_hs(h, inp)} exists"


def _render(nodes: Sequence[Node], inp: str) -> str:
    return "".join(_render_one(n, inp) for n in nodes)


def _render_one(node: Node, inp: str, disabled: str = "") -> str:
    data = _leaf_data(node, inp)
    if data is not None:
        return _line(data, disabled=disabled)
    dis = f' Disabled="{_esc(disabled)}"' if disabled else ""
    match node:
        case Raw(xml, _):
            return xml
        case Off(inner, value):
            if _leaf_data(inner, inp) is not None or isinstance(
                inner, (Each, Loop, Block, Call, Unknown, Case)
            ):
                return _render_one(inner, inp, value)
            return f'<Block Data="Off" Disabled="{_esc(value)}"><List>{_render((inner,), inp)}</List></Block>'
        case If(arms, form) as n:
            (k0, c0, b0), rest = arms[0], arms[1:]
            if form == "inbody":
                content = _render(b0, inp) + "".join(
                    _line(_cond(k, c, inp)) + _render(b, inp) for k, c, b in rest
                )
                return f'<If Data="{_esc(_cond(k0, c0, inp))}"{dis}><List>{content}</List></If>'
            chain = "".join(
                _line(_cond(k, c, inp), _render(b, inp), "1" if i == n.off_arm else "")
                for i, (k, c, b) in enumerate(arms)
            )
            if form == "wrapper":
                return f"<If{dis}><List>{chain}</List></If>"
            if form == "wrapper-bare":  # the branch lines sit directly in the <If>, no <List>
                return f"<If{dis}>{chain}</If>"
            if form == "sibling":
                off = ' Disabled="1"' if n.off_arm == 0 else ""
                chain = (
                    f'<If Data="{_esc(_cond(k0, c0, inp))}"{off}>'
                    f"<List>{_render(b0, inp)}</List></If>"
                )
                chain += "".join(
                    _line(_cond(k, c, inp), _render(b, inp), "1" if i + 1 == n.off_arm else "")
                    for i, (k, c, b) in enumerate(rest)
                )
            return chain if not dis else f'<Block Data="Off"{dis}><List>{chain}</List></Block>'
        case Case(pre, arms):
            content = _render(pre, inp) + "".join(
                _line(f'Matching "M{i}"') + _render(a, inp) for i, a in enumerate(arms)
            )
            return f'<Case Data="ChooseFrom (x)"{dis}><List>{content}</List></Case>'
        case Each(body, over, form):
            if over is None:
                data = "ForEach %SRC/OBX $obx"  # a path into a handle and a variable: binds nothing
            elif over.cls == "plain":
                data = f"ForEach {over.name} in %SRC/OBX"
            elif over.cls == "verbless":  # a <Foreach> whose @Data does not start with its verb
                data = f"{over.name} in %SRC/OBX"
            elif over.cls == "rootish":  # a path span that may still mean the whole tree
                data = f"{_kw('ForEach')} {_hs(H(over.name), inp)}{_span('path', '/.')}"
            else:
                data = f"{_kw('ForEach')} {_hs(over, inp)}"
            if form == "line":
                return _line(data, _render(body, inp), disabled)
            return f'<Foreach Data="{_esc(data)}"{dis}><List>{_render(body, inp)}</List></Foreach>'
        case Loop(body):
            return f'<Loop Data="Loop"{dis}><List>{_render(body, inp)}</List></Loop>'
        case Try(body, catches, into, form):
            cdata = f"{_kw('Catch')} into {_hs(into, inp)}" if into else "Catch"
            if form == "inbody":
                content = _render(body, inp) + "".join(
                    _line(cdata) + _render(c, inp) for c in catches
                )
                return f"<Try{dis}><List>{content}</List></Try>"
            caught = "".join(_line(cdata, _render(c, inp)) for c in catches)
            if form == "wrapper":
                return f"<Try{dis}><List>{_line('Try', _render(body, inp))}{caught}</List></Try>"
            chain = f"<Try><List>{_render(body, inp)}</List></Try>{caught}"
            return chain if not dis else f'<Block Data="Off"{dis}><List>{chain}</List></Block>'
        case Block(body, label, _):
            return f'<Block Data="{_esc(label)}"{dis}><List>{_render(body, inp)}</List></Block>'
        case Call(body, passing, inlined):
            line = f'ActionListCall "Sub"{passing}'
            if not inlined:
                return _line(line, disabled=disabled)
            return f'<Call Data="{_esc(line)}"{dis}><Actions>{_render(body, inp)}</Actions></Call>'
        case Unknown(body):
            return f'<Switch Data="Mystery"{dis}><List>{_render(body, inp)}</List></Switch>'
        case Orphan(kind, body, off):
            return _line(kind, disabled=off) + _render(body, inp)
        case Nested(body, verb):
            return _line(_kw(verb), _render(body, inp), disabled)
        case FlatOpen(body):
            return _line('If (x = "1")') + _render(body, inp) + _line("EndIf")
        case OffList(body):
            return f'<List Disabled="1">{_render(body, inp)}</List>'
    raise AssertionError(f"unrendered node {node!r}")


def _package(body: str) -> str:
    return f'<Package Name="ACME X"><ActionList Name="T"><List>{body}</List></ActionList></Package>'


# --- the guard's own allow-list walker ------------------------------------------------------------
#
# The whole-list gate's specification, written a second time and on purpose apart from the importer:
# nothing here imports or calls the importer's gate. Where the head's output differs from step 1, the
# list must be fully understood by THIS walker, or the importer's gate is wider than the allow-list.


# Each allowed statement as ONE whole-string template, matched against the entire ``@Data`` at once:
# the exact spelling, spacing and span quoting, not a token walk. H names a handle span, R the root
# path span, F a single-occurrence field path span (never MSH-1 or MSH-2), and L a quoted literal span.
def _h(n: int) -> str:
    return (
        rf"<span class='(?P<c{n}>input-handle|other-handle)'>"
        rf"(?P<h{n}>%[A-Za-z][A-Za-z0-9_]{{0,39}})</span>"
    )


_R = r"<span class='path'>/</span>"
_F = (
    r"<span class='path'>/(?:MSH-(?![12](?![0-9]))|(?:EVN|PID|PD1|PV1|PV2|MRG|ACC|UB1|UB2)-)"
    r"[1-9][0-9]*(?:-[1-9][0-9]*){0,2}</span>"
)
# A written value: printable ASCII less the quote, the markup characters and the HL7 delimiters.
_VAL = r"<span class='literal'>\"(?P<v>(?:(?![\"&<>\\^|~])[ -~])*)\"</span>"


def _kwd(verb: str) -> str:
    return f"<span class='keyword'>{verb}</span>"


_TEMPLATES = {
    "MsgTreeCopy": re.compile(_kwd("MsgTreeCopy") + " " + _h(1) + _R + " to " + _h(2) + _R),
    "MsgCreate": re.compile(
        _kwd("MsgCreate")
        + " "
        + _h(1)
        + r" as <span class='literal'>\"[A-Z0-9]{3}\^[A-Z0-9]{3}(?:\^[A-Z0-9_]{3,7})?\"</span>"
        + r" version <span class='literal'>\"2\.[1-9](?:\.[1-9])?\"</span>"
    ),
    "ItemCopy": re.compile(_kwd("ItemCopy") + " " + _VAL + " to " + _h(1) + _F),
    "ItemClear": re.compile(_kwd("ItemClear") + " " + _h(1) + _F),
    "ItemAppend": re.compile(_kwd("ItemAppend") + " " + _VAL + " to " + _h(1) + _F),
    "MsgLog": re.compile(_kwd("MsgLog") + " " + _h(1)),
    "MsgSend": re.compile(_kwd("MsgSend") + " " + _h(1) + " to connection " + _VAL),
}
_G_CONTROL_WORDS = frozenset(
    [
        "if",
        "elseif",
        "else",
        "foreach",
        "loop",
        "loopexit",
        "try",
        "catch",
        "choosefrom",
        "case",
        "matching",
        "msgsend",
        "actionlistcall",
        "returns",
        "actionlistexit",
        "actionliststop",
    ]
)


def _g_statement(data: str, handles: list[tuple[str, str]], writes: list[str]) -> bool:
    """Whether ``data`` is one allowed statement; record its handles and what it overwrites."""
    for verb, template in _TEMPLATES.items():
        found = template.fullmatch(data)
        if found is None:
            continue
        named = found.groupdict()
        pairs = [(named[f"h{n}"], named[f"c{n}"]) for n in (1, 2) if named.get(f"h{n}")]
        if verb == "MsgSend" and not named["v"].strip():
            return False
        handles.extend(pairs)
        if verb in ("MsgTreeCopy", "MsgCreate"):
            writes.append(pairs[-1][0])
        return True
    return False


def _fully_understood(xml: str) -> bool:
    """Whether every element of the list, at every depth, is on the allow-list (ADR 0086)."""
    from messagefoundry._vendor.defusedxml.ElementTree import fromstring

    try:
        (action_list,) = list(fromstring(_package(xml)))
    except Exception:  # noqa: BLE001 - malformed is not understood
        return False
    handles: list[tuple[str, str]] = []
    writes: list[str] = []

    def walk(elem: Any) -> bool:
        for child in elem:
            if (child.text or "").strip() or (child.tail or "").strip():
                return False
            attrs = dict(child.attrib)
            if child.tag == "List":
                if attrs or not walk(child):
                    return False
                continue
            off = attrs.pop("Disabled", None)
            if off is not None and off.lower() not in ("1", "true", "yes"):
                return False
            data = attrs.pop("Data", "")
            if attrs:
                return False
            if child.tag == "Line":
                if len(child) or not _g_statement(data, handles, writes):
                    return False
            elif child.tag != "Block" or data or not walk(child):
                return False
        return True

    if set(action_list.attrib) - {"Name", "Desc"} or (action_list.text or "").strip():
        return False
    if not walk(action_list):
        return False
    classes: dict[str, set[str]] = {}
    for text, cls in handles:
        classes.setdefault(text, set()).add(cls)
    inputs = {t for t, c in classes.items() if "input-handle" in c}
    return (
        all(len(c) == 1 for c in classes.values())
        and len({t.lower() for t in classes}) == len(classes)
        and len(inputs) <= 1
        and not inputs & set(writes)
    )


# --- the oracle -----------------------------------------------------------------------------------

Val = tuple[Any, ...]
IN: Val = ("in",)
UNK: Val = ("unknown",)
EMPTY: Val = ("empty",)
_DISABLED_SURE = frozenset({"1", "true", "yes"})
_PLAIN_PASS = re.compile(r"(?: pass \S+)?")


class _Env:
    def __init__(self, default: frozenset[Val] = frozenset({EMPTY})) -> None:
        self.vals: dict[str, frozenset[Val]] = {}
        self.default = default
        # No path reaches this point: an exit ended every one that got here.
        self.ended = False
        # Some path that would have reached this point may have stopped before it: an exit on one
        # arm, or something whose completion nothing here can tell (an unmodelled element, a call
        # whose list is not inlined, a LoopExit with no loop, an orphan marker).
        self.may_end = False

    def get(self, key: str) -> frozenset[Val]:
        return frozenset() if self.ended else self.vals.get(key, self.default)

    def copy(self) -> _Env:
        env = _Env(self.default)
        env.vals = dict(self.vals)
        env.ended = self.ended
        env.may_end = self.may_end
        return env

    def havoc(self) -> None:
        self.vals = {}
        self.default = frozenset({UNK})  # an ended env stays ended: get() answers nothing

    def same(self, other: _Env) -> bool:
        keys = self.vals.keys() | other.vals.keys()
        return (
            self.ended == other.ended
            and self.may_end == other.may_end
            and self.default == other.default
            and all(self.get(k) == other.get(k) for k in keys)
        )


def _join(envs: Sequence[_Env]) -> _Env:
    live = [e for e in envs if not e.ended]
    if not live:
        out = _Env()
        out.ended = True
        return out
    out = _Env(frozenset().union(*(e.default for e in live)))
    for key in set().union(*(e.vals.keys() for e in live)):
        out.vals[key] = frozenset().union(*(e.get(key) for e in live))
    out.may_end = len(live) < len(envs) or any(e.may_end for e in live)
    return out


@dataclass
class _Ctx:
    # Whether this point runs on the path where every placeholder condition is false.
    dead: bool = True
    loops: list[list[_Env]] = field(default_factory=list)
    trys: list[list[_Env]] = field(default_factory=list)
    # Whether this point sits where the import lost the export's scope (an unmodelled element's
    # body, or what follows a branch marker with no construct): it may run, or not, or repeat.
    doubt: bool = False

    def cond(self) -> _Ctx:
        return _Ctx(False, self.loops, self.trys, self.doubt)

    def lost(self) -> _Ctx:
        return _Ctx(False, self.loops, self.trys, True)


class _Oracle:
    """What the export may send at each ``MsgSend``, over every path, in one reading of names."""

    def __init__(self, shape: Shape, fold: bool) -> None:
        self.fold = fold
        self.inp_key = self.key(shape.inp)
        self.sends: dict[str, set[Val]] = {}
        self.send_keys: dict[str, set[str]] = {}
        self.dead: set[str] = set()
        self.doubt: set[str] = set()
        self.may_skip: set[str] = set()
        # Each tree's field writes, path to literal: a later write to a field replaces the earlier.
        self.lits: dict[Val, dict[str, str]] = {}
        # The literals each send's tree held AT the send: a later write changes the tree in
        # Corepoint, not the message already sent.
        self.sent_lits: dict[str, set[str]] = {}
        env = _Env()
        env.vals[self.inp_key] = frozenset({IN})
        self.run(shape.nodes, env, _Ctx())

    def key(self, name: str) -> str:
        bare = name.strip().lstrip("%").rstrip("/")
        if self.fold:
            bare = unicodedata.normalize(
                "NFKC", unicodedata.normalize("NFKC", bare).upper().casefold()
            )
        return bare

    def run(self, nodes: Sequence[Node], env: _Env, ctx: _Ctx) -> _Env:
        for node in nodes:
            env = self.step(node, env, ctx)
            for states in ctx.trys:
                states.append(env.copy())
        return env

    def step(self, node: Node, env: _Env, ctx: _Ctx) -> _Env:  # noqa: C901 - one arm per node kind
        match node:
            case Clone(src, dst, uid, _):
                new: set[Val] = set()
                for v in env.get(self.key(src.name)):
                    if v in (UNK, EMPTY):
                        new.add(UNK)
                        continue
                    root = v[2] if v[0] == "clone" else v
                    made: Val = ("clone", uid, root)
                    # A copy holds what its source held at the copy, and nothing written later.
                    self.lits.setdefault(made, {}).update(self.lits.get(v, {}))
                    new.add(made)
                env.vals[self.key(dst.name)] = frozenset(new)
            case Create(h, k, good, _):
                env.vals[self.key(h.name)] = frozenset({("create", k) if good else UNK})
            case Write(h, lit, path, _, verb):
                key = self.key(h.name)
                vals = env.get(key)
                for v in vals - {UNK, EMPTY}:
                    fields = self.lits.setdefault(v, {})
                    if verb == "ItemClear":
                        fields[path] = ""
                    elif verb == "ItemAppend":
                        fields[path] = fields.get(path, "") + lit
                    else:
                        fields[path] = lit
                if EMPTY in vals:  # a write into nothing may build a tree
                    env.vals[key] = (vals - {EMPTY}) | {UNK}
            case Log():
                pass
            case SendS(h, dest, _):
                self.sends.setdefault(dest, set()).update(env.get(self.key(h.name)))
                for v in env.get(self.key(h.name)):
                    text = "".join(self.lits.get(v, {}).values())
                    self.sent_lits.setdefault(dest, set()).update(_LITERAL.findall(text))
                self.send_keys.setdefault(dest, set()).add(self.key(h.name))
                if ctx.dead and not env.ended:
                    self.dead.add(dest)
                if ctx.doubt:
                    self.doubt.add(dest)
                if env.may_end:
                    self.may_skip.add(dest)
            case Unread():
                env.havoc()
            case Exit():
                # An exit ends the list: nothing after it runs on this path. Neither importer
                # models it (both render a TODO), so a send after it that the head makes live is
                # a send Corepoint never makes.
                env = env.copy()
                env.ended = True
            case LoopExit():
                if ctx.loops:
                    ctx.loops[-1].append(env.copy())
                else:  # with no loop here, it may leave a caller's loop, ending this list
                    stopped = env.copy()
                    stopped.ended = True
                    env = _join([env, stopped])
            case Raw(_, havoc):
                if havoc:
                    env.havoc()
            case If(arms, _, off_arm):
                # A condition reads the handle it names; it never binds one (ADR 0086). A ForEach
                # or a Catch line may bind the handle it names, and those two do (below).
                outs = [env.copy()]  # every condition is a placeholder, so no arm may run
                for i, (_, _, body) in enumerate(arms):
                    if i == off_arm:
                        continue  # a disabled branch line never runs
                    # What follows a disabled branch line has nothing certain to continue.
                    arm_ctx = ctx.lost() if 0 <= off_arm < i else ctx.cond()
                    outs.append(self.run(body, env.copy(), arm_ctx))
                env = _join(outs)
            case Case(pre, arms):
                env = self.run(pre, env, ctx)
                outs = [env.copy()] + [self.run(a, env.copy(), ctx.cond()) for a in arms]
                env = _join(outs)
            case Each(body, over, _):
                if over is not None:
                    env.vals[self.key(over.name)] = frozenset({UNK})
                env = self.loop(body, env, ctx)
            case Loop(body):
                env = self.loop(body, env, ctx)
            case Try(body, catches, into, _):
                if not catches:
                    return self.run(body, env, ctx)
                states = [env.copy()]
                inner = _Ctx(ctx.dead, ctx.loops, [*ctx.trys, states], ctx.doubt)
                out = self.run(body, env.copy(), inner)
                start = _join(states)
                if into is not None:
                    start.vals[self.key(into.name)] = frozenset({UNK})
                outs = [out] + [self.run(c, start.copy(), ctx.cond()) for c in catches]
                env = _join(outs)
            case Block(body, _, havoc):
                if havoc:
                    env.havoc()
                env = self.run(body, env, ctx)
            case Call(body, passing, inlined):
                plain = _PLAIN_PASS.fullmatch(passing) is not None
                if inlined and plain and body and all(isinstance(n, Log) for n in body):
                    return env  # a list that only logs writes nothing, whatever its scope
                # Nothing ties the called list's names to the caller's: what it sends is unknown,
                # and afterwards so is every caller handle. A list nothing here can see, or one
                # that may stop, may stop the caller too.
                called = self.run(body, _Env(frozenset({UNK})), ctx)
                env.havoc()
                if not inlined or called.ended or called.may_end:
                    env.may_end = True
            case Unknown(body) | Nested(body):
                env.havoc()
                env = _join([env.copy(), self.run(body, env.copy(), ctx.lost())])
                env.havoc()
                env.may_end = True  # an unmodelled construct may itself stop the list
            case FlatOpen(body) | OffList(body):
                env = _join([env.copy(), self.run(body, env.copy(), ctx.lost())])
            case Off(inner, value):
                if value.strip().lower() in _DISABLED_SURE:
                    return env
                env = _join([env.copy(), self.run((inner,), env.copy(), ctx.cond())])
            case Orphan(_, body, _):
                env = _join([env.copy(), self.run(body, env.copy(), ctx.lost())])
                env.may_end = True  # what a marker with no construct means is not known
        return env

    def loop(self, body: tuple[Node, ...], env: _Env, ctx: _Ctx) -> _Env:
        cur = env
        for _ in range(16):
            breaks: list[_Env] = []
            inner = _Ctx(False, [*ctx.loops, breaks], ctx.trys, ctx.doubt)
            out = self.run(body, cur.copy(), inner)
            nxt = _join([cur, out, *breaks])
            if nxt.same(cur):
                return cur
            cur = nxt
        cur.havoc()
        return cur


@dataclass
class _Verdict:
    """Both readings of handle names, joined."""

    inp_keys: tuple[str, ...]
    sends: dict[str, set[Val]]
    keys: dict[str, list[tuple[str, str]]]  # dest -> [(input key, sent key)] per reading
    dead: set[str]
    doubt: set[str]
    may_skip: set[str]
    sent_lits: dict[str, set[str]]


def _oracle(shape: Shape) -> _Verdict:
    worlds = [_Oracle(shape, fold) for fold in (False, True)]
    verdict = _Verdict(tuple(w.inp_key for w in worlds), {}, {}, set(), set(), set(), {})
    for w in worlds:
        for dest, vals in w.sends.items():
            verdict.sends.setdefault(dest, set()).update(vals)
        for dest, keys in w.send_keys.items():
            verdict.keys.setdefault(dest, []).extend((w.inp_key, k) for k in keys)
        verdict.dead |= w.dead
        verdict.doubt |= w.doubt
        verdict.may_skip |= w.may_skip
        for dest, lits in w.sent_lits.items():
            verdict.sent_lits.setdefault(dest, set()).update(lits)
    return verdict


def _kind(value: Val) -> str:
    """What an observed message can show of a tree: the input object, a copy of the input, or the
    message one ``MsgCreate`` built (or a copy of it)."""
    if value == IN:
        return "IN"
    if value[0] == "create":
        return f"C{value[1]}"
    root = value[2]
    return "COPY-IN" if root == IN else f"C{root[1]}"


# --- running both importers -----------------------------------------------------------------------

_INPUT = (
    "MSH|^~\\&|A|B|C|D|20260930||ADT^A01|CTRL|P|2.5.1\rEVN|A01\rPID|1||123\rPV1|1|I\rOBX|1|ST|X||Y"
)
_LITERAL = re.compile(r"W\d+Z")


@dataclass
class _Run:
    src: str
    # Every Send the handler made, including those made before a later refusal raised: a refusal
    # dead-letters the message, but it is a TODO, and once a human finishes it those Sends deliver.
    # Reading only a completed run let one late refusal hide every wrong send ahead of it.
    sends: list[tuple[str, object]]
    inp: Message | None


def _execute(src: str, where: Path) -> _Run:
    if not src:
        return _Run("", [], None)
    registry = Registry()
    namespace: dict[str, Any] = {"__name__": "mefor_differential_generated"}
    # Every refusal is read as a human deleting it: the handler runs on past it, so a send after a
    # refusal is executed and checked too, in both importers alike.
    runnable = _REFUSAL.sub(r"\1pass  # refusal removed by the guard", src)
    with _loading(read_config_snapshot(where, strict=False), registry):
        exec(compile(runnable, _GENERATED, "exec"), namespace)
    inp = Message.parse(_INPUT)
    try:
        result = registry.handlers["t"](inp)
    except Exception as exc:  # noqa: BLE001 - a refusal or a write that cannot land
        items: list[Any] = []
        tb = exc.__traceback__
        while tb is not None:
            if tb.tb_frame.f_code.co_filename == _GENERATED:
                items = list(tb.tb_frame.f_locals.get("sends", []))
            tb = tb.tb_next
    else:
        items = [] if result is None else result if isinstance(result, list) else [result]
    return _Run(src, [(item.to, item.message) for item in items], inp)


_GENERATED = "generated-by-the-corepoint-import.py"
_REFUSAL = re.compile(r"^(\s*)raise NotImplementedError\(.*\)$", re.MULTILINE)


def _observed(message: object, inp: Message | None) -> str:
    if message is inp:
        return "IN"
    if not isinstance(message, Message):
        return "OTHER"
    trigger = message.field("MSH-9.2") or ""
    if trigger == "A01":
        return "COPY-IN"
    match = re.fullmatch(r"A(\d\d)", trigger)
    return f"C{int(match.group(1))}" if match else "OTHER"


# The step 1 path sends ``msg.copy()`` (BACKLOG #5823), which is still a send of msg. A bare local,
# ``msg`` included, also reads as a send of it; a ``<local>.copy()`` of another local does not match.
# So a head step 1 send that lost its copy reads like a correct one here. The module docstring
# says which checks see that.
_LIVE_SEND = re.compile(
    r'^(\s*)sends\.append\(Send\("([^"]+)", (msg(?=\.copy\(\)\)\))|\w+(?=\)\)))'
)
# A line that binds a local other than msg, or sends one.
_LOCAL_LINE = re.compile(
    r"^(\s*)(?:\w+_msg(?:_\d+)? = |sends\.append\(Send\(\"[^\"]+\", (?!msg\))\w+\)\))"
)


def _live_sends(src: str) -> list[tuple[int, str, str]]:
    return [
        (len(m.group(1)), m.group(2), m.group(3))
        for m in map(_LIVE_SEND.match, src.splitlines())
        if m is not None
    ]


_RETURNED_SEND = re.compile(r'Send\("([^"]+)", msg\)')


def _trailing_sends(src: str) -> list[str]:
    """Every destination a handler's closing ``return`` delivers to. :func:`_live_sends` reads the
    ``sends.append`` lines alone, and a handler with no send the render reaches ends on a
    ``return Send(...)`` for every destination in its tree."""
    return [
        dest
        for line in src.splitlines()
        if line.startswith("    return ")
        for dest in _RETURNED_SEND.findall(line)
    ]


def _send_indent(src: str, dest: str, *, live_only: bool = False) -> int | None:
    """The shallowest code line (not a comment) that sends, or refuses to send, to ``dest``. With
    ``live_only``, a live send only: a refusal at any depth fails closed."""
    token = re.compile(
        rf'Send\("{re.escape(dest)}"'
        if live_only
        else rf'"{re.escape(dest)}"|to {re.escape(dest)}:'
    )
    found = [
        len(line) - len(line.lstrip())
        # The handler only: the module's outbound() declarations name every destination at indent 0.
        for line in src.split("@handler")[-1].splitlines()
        if token.search(line) and not line.lstrip().startswith("#")
    ]
    return min(found) if found else None


#: What :func:`_generate` returns: the module, and ``(mapped, unmapped names, disabled)`` for
#: each handler.
_Out = tuple[str, tuple[tuple[int, list[str], int], ...]]


def _generate(module: Any, xml: str) -> _Out:
    """The generated module and the summary counts, or ``("", ())`` when the import refuses."""
    try:
        channel = module.parse_package(_package(xml))[0]
        src = module.generate_module(channel)
    except module.CorepointImportError:
        return "", ()
    return src, tuple(module._count_steps(h.steps, in_loop=False) for h in channel.handlers)


def _violations(shape: Shape) -> list[str]:
    """Every way the head breaks the whole-list gate's invariant for ``shape``.

    The gate is closed, and then the head's module and summary counts are step 1's byte for byte;
    or it is open, and then the guard's OWN walker (:func:`_fully_understood`, never the importer's
    gate) must find every element allow-listed, and every oracle check must pass."""
    xml = _render(shape.nodes, shape.inp)
    head_out, step1_out = _generate(head, xml), _generate(step1, xml)
    if head_out == step1_out:
        return []
    found: list[str] = []
    if not step1_out[0]:
        found.append("(refusal) step 1 refuses the list, and the head renders it")
    if not head_out[0]:
        found.append("(refusal) the head refuses a list step 1 renders")
    if not _fully_understood(xml):
        found.append("(gate) the head differs from step 1 on a list that is not fully understood")
    return found + _oracle_violations(shape, head_out[0], step1_out[0])


def _oracle_violations(shape: Shape, head_src: str, step1_src: str) -> list[str]:
    """Every way the head's handler for ``shape`` fails open against step 1 and the oracle.

    Run only where the head differs from step 1, so nothing step 1 also renders is exempt: every
    live send of the head must be provable, and every message it delivers must carry exactly the
    literals its tree held at the send."""
    verdict = _oracle(shape)
    out_head = _execute(head_src, _WHERE)
    out_step1 = _execute(step1_src, _WHERE)
    found: list[str] = []

    def provable(dest: str, local_is_msg: bool) -> str:
        values = verdict.sends.get(dest, set())
        if len(values) != 1:
            return f"the export may send {len(values)} different trees there"
        (value,) = values
        if value in (UNK, EMPTY):
            return "the export sends a tree nobody can identify there"
        if local_is_msg != (value == IN):
            return (
                f"the local is {'msg' if local_is_msg else 'a copy'} but the tree is {_kind(value)}"
            )
        return ""

    # (ii), static: no send line is shallower in the head than in step 1.
    for dest in verdict.sends:
        h_at = _send_indent(out_head.src, dest, live_only=True)
        s_at = _send_indent(out_step1.src, dest)
        if h_at is not None and s_at is not None and h_at < s_at:
            found.append(f"(ii) {dest} sits at indent {h_at} in the head, {s_at} in step 1")

    # The gate admits no construct: a local other than msg is bound and sent only at the handler's
    # own level.
    for line in out_head.src.split("@handler")[-1].splitlines():
        found_local = _LOCAL_LINE.match(line)
        if found_local and len(found_local.group(1)) != 4:
            found.append(f"(level) a local is bound or sent below the handler level: {line}")

    # Every live send line of the head, on every path.
    for _, dest, local in _live_sends(out_head.src):
        is_msg = local == "msg"
        if is_msg:
            # (iii): msg only for the input handle, in every reading of names, and only when the
            # export does not provably send another tree.
            if any(sent != inp for inp, sent in verdict.keys.get(dest, [])):
                found.append(f"(iii) {dest} sends msg for a handle that is not the input")
            values = verdict.sends.get(dest, set())
            if values and not values & {IN, UNK, EMPTY}:
                found.append(f"(iii) {dest} sends msg where the export sends another tree")
        if dest in verdict.doubt:
            found.append(f"(ii) {dest} sends {local} live where the import lost the scope")
            continue
        if dest in verdict.may_skip:
            found.append(f"(reach) {dest} sends {local} live, but Corepoint may stop before it")
            continue
        why = provable(dest, is_msg)
        if why:
            found.append(f"(render) {dest} sends {local} live: {why}")

    # (i) and (ii), executed on the path where every placeholder condition is false.
    if out_head.sends:
        for dest, message in out_head.sends:
            seen = _observed(message, out_head.inp)
            if dest not in verdict.dead:
                found.append(f"(ii) {dest} is delivered, but the export sends it only in a branch")
                continue
            why = provable(dest, seen == "IN")
            if why:
                found.append(f"(i) {dest} is delivered as {seen}: {why}")
                continue
            (value,) = verdict.sends[dest]
            if _kind(value) != seen:
                found.append(f"(i) {dest} delivers {seen}; the export sends {_kind(value)}")
            assert isinstance(message, Message)
            held = set(_LITERAL.findall(message.encode()))
            stray = held - verdict.sent_lits.get(dest, set())
            if stray:
                found.append(
                    f"(i) {dest} carries {sorted(stray)}, written to another tree or after the send"
                )
            missing = verdict.sent_lits.get(dest, set()) - held
            if missing:
                found.append(f"(i) {dest} lacks {sorted(missing)}, which its tree held at the send")
    return found


_WHERE = Path(__file__).parent / "fixtures" / "corepoint"


# --- generating shapes ----------------------------------------------------------------------------

_INPUTS = ("%ADT", "ADT", "%ADT-1", "%Eingang")
_OTHERS = ("%OUT", "%OUT-A", "%OUT.A", "%AUSGANGÄ", "OUT", "%Ω", "%OUT$1", "%ADT2")


class _Build:
    """Fresh destinations, literals, uids and message types for one shape."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.n = 0
        self.inp = H(rng.choice(_INPUTS))
        out = rng.choice(_OTHERS)
        self.out = H(out)
        self.new = H(rng.choice([o for o in _OTHERS if o != out] + ["%NEW"]))
        # Sometimes a statement spells a handle in another case; sometimes markup is mixed.
        self.variant = rng.random() < 0.25
        self.mode = rng.choices(("role", "mixed", "plain"), (6, 3, 1))[0]

    def _next(self) -> int:
        self.n += 1
        return self.n

    def m(self) -> bool:
        return self.mode == "role" or (self.mode == "mixed" and self.rng.random() < 0.6)

    def spell(self, h: H) -> H:
        # A case variant is never tagged input-handle: the exporter's markup names the list's real
        # input, and a tag on another spelling would make the markup and the oracle disagree.
        if self.variant and self.rng.random() < 0.3:
            return H(h.name.swapcase())
        return h

    def clone(self, src: H, dst: H) -> Clone:
        return Clone(self.spell(src), self.spell(dst), self._next(), self.m())

    def create(self, h: H, good: bool = True) -> Create:
        # Never ADT^A01: that is the synthetic input's type, which _observed reads as a copy of it.
        return Create(self.spell(h), 2 + self._next() % 97, good, self.m())

    def write(self, h: H) -> Write:
        return Write(
            self.spell(h), f"W{self._next()}Z", self.rng.choice(("/PID-8", "/MSH-10")), self.m()
        )

    def send(self, h: H) -> SendS:
        return SendS(self.spell(h), f"OB_{self._next()}", self.m())

    def log(self, h: H) -> Log:
        return Log(self.spell(h), self.m())

    def unread(self) -> Unread:
        kind = self.rng.choice(("merge", "var", "worded"))
        return Unread(kind, self.spell(self.new), self.spell(self.out), self.m())


def _payloads(b: _Build) -> dict[str, tuple[Node, ...]]:
    i, o, n = b.inp, b.out, b.new
    return {
        "rebuild-send": (b.create(o), b.send(o)),
        "send": (b.send(o), b.send(i)),
        "clone-write": (b.clone(i, o), b.write(o), b.write(i)),
        "havoc": (b.unread(),),
        "create-new-send": (b.create(n), b.send(n)),
        "reclone-from-new": (b.clone(n, o), b.send(o)),
    }


_IF_FORMS = ("inbody", "wrapper", "wrapper-bare", "lines", "sibling")
_TRY_FORMS = ("inbody", "wrapper", "sibling")


def _wrap(kind: str, body: tuple[Node, ...], b: _Build) -> Node:
    """Wrap ``body`` in one construct of ``kind``; the spelling is drawn from ``b``'s seed."""
    rng = b.rng
    named = b.spell(rng.choice((b.inp, b.out))) if rng.random() < 0.5 else None
    if named is not None and rng.random() < 0.3:
        named = H(named.name, "plain")
    # How a ForEach names what it binds: role markup, markup-free, without its verb first, or in
    # a span whose class the reader must not trust (a variable or literal holding a handle name).
    over = None
    if rng.random() < 0.6:
        over_cls = rng.choice(
            ("", "plain", "verbless", "variable", "literal", "handle", "description", "rootish")
        )
        over = H(b.spell(rng.choice((b.inp, b.out))).name, over_cls)
    form = rng.choice(_IF_FORMS)
    if kind == "if":
        return If((("If", named, body),), form)
    if kind == "else":
        return If((("If", named, (b.log(b.inp),)), ("Else", None, body)), form)
    if kind == "elseif":
        return If((("If", None, ()), ("ElseIf", named, body), ("Else", None, ())), form)
    if kind == "elseif-else":
        return If(
            (("If", None, ()), ("ElseIf", named, (b.log(b.inp),)), ("Else", None, body)), form
        )
    if kind == "case":
        return Case((), (body, ())) if rng.random() < 0.5 else Case(body, ((b.log(b.inp),),))
    if kind == "each":
        form = (
            "elem" if over is not None and over.cls == "verbless" else rng.choice(("elem", "line"))
        )
        return Each(body, over, form)
    if kind == "loop":
        return Loop((*body, LoopExit())) if rng.random() < 0.5 else Loop(body)
    if kind == "try":
        return Try(body, ((b.log(b.inp),),), named, rng.choice(_TRY_FORMS))
    if kind == "catch":
        return Try((b.log(b.inp),), (body,), named, rng.choice(_TRY_FORMS))
    if kind == "try-no-catch":
        return Try(body, (), None, "inbody")
    if kind == "block":
        return Block(body)
    if kind == "call":
        passing = rng.choice(("", f" pass {b.out.name}", f" pass {b.inp.name}"))
        return Call(body, passing)
    if kind == "call-logs":
        return Block((Call((b.log(H("%P")),), rng.choice(("", f" pass {b.inp.name}"))), *body))
    if kind == "call-bare":
        return Block((Call((), f" pass {b.out.name}", inlined=False), *body))
    if kind == "unknown":
        return Unknown(body)
    if kind == "off":
        return Off(Block(body), "1")
    if kind == "off-unsure":
        return Off(Block(body), "on")
    if kind == "orphan":
        return Block((Orphan(rng.choice(("Else", "Catch", "Matching")), body),))
    if kind == "disabled-marker":
        # One branch marker carries @Disabled, so it continues nothing and what follows it folds
        # into the arm before it.
        value = rng.choice(("1", "on"))
        return rng.choice(
            (
                Try((b.log(b.inp), Orphan("Catch", body, value)), ((b.log(b.inp),),)),
                Case((Orphan("Matching", body, value),), ((b.log(b.inp),),)),
                If((("If", None, (b.log(b.inp), Orphan("Else", body, value))),)),
                Each((Orphan("Else", body, value),)),
            )
        )
    if kind == "disabled-branch-line":
        arms: tuple[Arm, ...] = (("If", None, (b.log(b.inp),)), ("Else", None, body))
        return If(arms, rng.choice(_IF_FORMS[1:]), off_arm=0)
    if kind == "nested-line":
        return Nested(body)
    if kind == "block-label":
        # A Block whose label is itself a writing statement, marked up, plain, or plain inside a
        # span of the label's own class.
        label = _leaf_data(b.clone(b.new, b.out), b.inp.name)
        assert label is not None
        if rng.random() < 0.3:
            plain = _leaf_data(Clone(b.new, b.out, 0, False), b.inp.name)
            assert plain is not None
            label = _span("block", plain)
        return Block(body, label, havoc=True)
    if kind == "may-stop-first":
        # Something that may stop the list, then the body.
        first: Node = rng.choice(
            (
                Off(Exit(), "on"),
                If((("If", None, (Exit(),)),)),
                If((("If", None, (LoopExit(),)),)),
                Try((LoopExit(),), ((b.log(b.inp),),)),
                Call((), "", inlined=False),
                Unknown(()),
                If(
                    (
                        ("If", None, (b.log(b.inp),)),
                        ("Else", None, (b.log(b.inp), Orphan("ElseIf", (Exit(),)))),
                    ),
                    "wrapper",
                ),
            )
        )
        return Block((first, *body))
    if kind == "flat-open":
        return FlatOpen(body)
    if kind == "disabled-list":
        return OffList(body)
    if kind == "stray":
        # A bodyless branch marker inside a construct that cannot continue it: the importer adopts
        # it and renders it after the construct, with its scope lost.
        stray = Orphan(rng.choice(("Else", "Catch", "Matching")), body)
        return rng.choice(
            (
                Each((stray,)),
                Loop((stray,)),
                Try((Orphan("Else", body),), ((b.log(b.inp),),)),
            )
        )
    raise AssertionError(kind)


_KINDS = (
    "if",
    "else",
    "elseif",
    "elseif-else",
    "case",
    "each",
    "loop",
    "try",
    "catch",
    "try-no-catch",
    "block",
    "call",
    "call-logs",
    "call-bare",
    "unknown",
    "off",
    "off-unsure",
    "orphan",
    "stray",
    "disabled-marker",
    "disabled-branch-line",
    "nested-line",
    "block-label",
    "may-stop-first",
    "flat-open",
    "disabled-list",
)


def _framed(b: _Build, middle: Node, name: str) -> Shape:
    """Clone the input and write the clone, run ``middle``, then send every handle."""
    i, o, n = b.inp, b.out, b.new
    nodes: tuple[Node, ...] = (
        b.clone(i, o),
        b.write(o),
        middle,
        b.send(o),
        b.send(i),
        b.send(n),
    )
    return Shape(name, i.name, nodes)


def _paired_shapes(seed: int) -> Iterator[Shape]:
    """Every ordered pair of constructs, nested two deep, with every payload."""
    rng = random.Random(seed)
    for outer in _KINDS:
        for inner in _KINDS:
            for payload in _payloads(_Build(random.Random(0))):
                b = _Build(random.Random(rng.random()))
                body = _payloads(b)[payload]
                middle = _wrap(outer, (b.log(b.inp), _wrap(inner, body, b)), b)
                yield _framed(b, middle, f"{outer}/{inner}/{payload}")


def _random_node(b: _Build, depth: int) -> Node:
    rng = b.rng
    if depth <= 0 or rng.random() < 0.45:
        return rng.choice(
            (
                lambda: b.clone(rng.choice((b.inp, b.new, b.out)), rng.choice((b.out, b.new))),
                lambda: b.create(rng.choice((b.out, b.new)), rng.random() < 0.9),
                lambda: b.write(rng.choice((b.inp, b.out, b.new))),
                lambda: b.send(rng.choice((b.inp, b.out, b.new))),
                lambda: b.log(rng.choice((b.inp, b.out))),
                lambda: b.unread(),
                lambda: Exit(),
            )
        )()
    body = tuple(_random_node(b, depth - 1) for _ in range(rng.randint(1, 3)))
    return _wrap(rng.choice(_KINDS), body, b)


def _random_shapes(seed: int, count: int) -> Iterator[Shape]:
    rng = random.Random(seed)
    for k in range(count):
        b = _Build(random.Random(rng.random()))
        middle = Block(tuple(_random_node(b, 3) for _ in range(rng.randint(1, 4))))
        yield _framed(b, middle, f"random-{k}")


# --- shapes the gate is meant to open -------------------------------------------------------------
#
# The constructs above all close the gate, so on their own they test only byte-identity. These draw
# from the allow-list alone (straight-line statements, unlabelled Blocks, surely disabled steps) with
# handles the gate reads, so the gate opens and the oracle's checks do the work. One in four also
# carries ONE spoiler, an element just outside the allow-list, so the gate's edge is tested too.

_SAFE_OTHERS = ("%OUT", "%NEW", "%OUT_A", "%X1", "%Tmp")


# Fields and components of segments the synthetic input carries, none inside another.
# /PID-8 twice, so a later write to a field it already wrote is common.
_OPEN_PATHS = ("/PID-8", "/PID-8", "/MSH-10", "/PID-5-1", "/PV1-2", "/EVN-1")


class _OpenBuild(_Build):
    def __init__(self, rng: random.Random) -> None:
        super().__init__(rng)
        self.inp = H("%ADT")
        self.out, self.new = (H(n) for n in rng.sample(_SAFE_OTHERS, 2))
        self.variant = False
        self.mode = "role"

    def write(self, h: H) -> Write:
        verb = self.rng.choice(("ItemCopy", "ItemCopy", "ItemAppend", "ItemClear"))
        return Write(h, f"W{self._next()}Z", self.rng.choice(_OPEN_PATHS), True, verb)


def _spoiler(b: _OpenBuild) -> Node:
    """One element just outside the allow-list."""
    o = b.out
    w = _leaf_data(Write(o, f"W{b._next()}Z"), b.inp.name)
    s = _leaf_data(b.send(o), b.inp.name)
    assert w is not None and s is not None
    return b.rng.choice(
        (
            Raw(_line(w.replace("ItemCopy", "itemcopy")), havoc=False),
            Raw(_line(s + _span("description", "note")), havoc=False),
            Raw(_line(s + _span("comment", "note")), havoc=False),
            Raw(_line(w).replace("<Line ", '<Line Enabled="false" ', 1), havoc=False),
            Raw(_line(w).replace("<Line ", '<Line Comment="note" ', 1), havoc=False),
            Raw(_line(w).replace("/PID-8", "//PID-8").replace("/MSH-10", "//MSH-10"), havoc=False),
            b.write(H(o.name.swapcase())),
            Write(o, f"W{b._next()}Z", "/PID-8", markup=False),
            Off(b.write(o), "on"),
            Block((b.write(o),), "itemclear OUT", havoc=True),
            Block((b.write(o),), "Patient MSH", havoc=False),
            If((("If", None, (b.write(o),)),)),
            Unread("merge", b.out, b.new),
            Clone(b.out, b.inp, b._next()),
            b.create(o, good=False),
            OffList((b.write(o),)),
        )
    )


def _open_node(b: _OpenBuild, depth: int) -> Node:
    rng = b.rng
    handles = (b.inp, b.out, b.new)
    roll = rng.random()
    if depth > 0 and roll < 0.12:
        body = tuple(_open_node(b, depth - 1) for _ in range(rng.randint(1, 3)))
        return Block(body, "")
    if roll < 0.18:
        return Off(_open_node(b, 0), rng.choice(("1", "true", "yes")))
    return rng.choice(
        (
            lambda: b.clone(rng.choice(handles), rng.choice((b.out, b.new))),
            lambda: b.create(rng.choice((b.out, b.new))),
            lambda: b.write(rng.choice(handles)),
            lambda: b.write(rng.choice(handles)),
            lambda: b.send(rng.choice(handles)),
            lambda: b.send(rng.choice(handles)),
            lambda: b.log(rng.choice(handles)),
        )
    )()


def _open_shapes(seed: int, count: int) -> Iterator[Shape]:
    rng = random.Random(seed)
    for k in range(count):
        b = _OpenBuild(random.Random(rng.random()))
        nodes = [_open_node(b, 2) for _ in range(rng.randint(2, 9))]
        if rng.random() < 0.25:
            nodes.insert(rng.randint(0, len(nodes)), _spoiler(b))
        yield Shape(f"open-{k}", b.inp.name, tuple(nodes))


# --- the fixed seeds: every repro from every review of PR 1900 ------------------------------------

_ADT, _OUT, _NEW, _P, _ERR = H("%ADT"), H("%OUT"), H("%NEW"), H("%P"), H("%ERR")


def _switched_off_wrapper_repros() -> Iterator[Shape]:
    """The shapes each review round of BACKLOG #2526 found, where a disabled wrapper commented out
    whole moved a live step onto a path that runs more often than main's. The last of them, a
    nested wrapper whose inner list closed a sibling, then an ``ElseIf`` and a send, ran the send
    after a loop for every message. A gate-closed list, so the head must render each as the
    baseline does, and the fail-closed amendment adds no live code to any."""
    after = _line("ItemClear %ADT/PID-19") + _line("MsgSend %ADT [OB_FLAT]")
    loop = '<Line Data="ForEach %ADT/OBX $o"><List>{x}</List></Line>'
    in_else = '<Line Data="If (a)"><List/></Line><Line Data="Else"><List>{x}</List></Line>'
    closed_if = (
        '<List Disabled="1"><List Disabled="1"><Line Data="If (a)"><List/></Line></List>'
        '<Line Data="Else"/></List>'
    )
    closed_try = (
        '<List Disabled="1"><List Disabled="1"><Line Data="Try"><List/></Line></List>'
        '<Line Data="Catch"/></List>'
    )
    grouped = (
        '<List Disabled="1"><Try><List Disabled="1"><Line Data="Try"><List/></Line></List>'
        '<Line Data="Catch"/></Try></List>'
    )
    repros = {
        "nested-closure-in-a-loop": loop.replace("{x}", closed_if + _line("ElseIf (b)") + after),
        "nested-closure-in-a-try": "<Try><List>"
        + _line("ItemClear %ADT/PID-3")
        + closed_if
        + _line("ElseIf (b)")
        + after
        + "</List></Try>",
        "nested-closure-in-an-else": in_else.replace("{x}", closed_try + _line("Catch") + after),
        "group-closure-in-a-loop": loop.replace("{x}", grouped + _line("Catch") + after),
        "two-catches-the-first-off": "<Try><List>"
        + _line("ItemClear %ADT/PID-3")
        + '<List Disabled="1">'
        + _line("Catch")
        + "</List>"
        + after
        + _line("Catch")
        + _line("MsgSend %ADT [OB_TWO]")
        + "</List></Try>",
        "else-in-a-loop": loop.replace(
            "{x}", '<List Disabled="1">' + _line("Else") + "</List>" + after
        ),
        # Code review of the re-cut, round 3. A send main left in a branch of a branch, which no
        # chain renders, made the handler's closing ``return Send(...)`` once the wrapper's
        # inline send was switched off: a delivery for every message.
        "branch-of-a-branch": _line(
            "If (x)", '<List Disabled="1">' + _line("MsgSend %ADT [OB_B]") + "</List>"
        )
        + _line(
            "Else", _line("ItemClear %ADT/PID-3") + _line("Else") + _line("MsgSend %ADT [OB_B]")
        ),
        # And a switched-off Catch left its Try re-raising into the Catch of a Try around it,
        # where main's Catch caught the raise.
        "nested-try-catch-off": _line(
            "Try",
            _line(
                "Try",
                _line("ItemClear %ADT/PID-3")
                + '<List Disabled="1">'
                + _line("Catch")
                + "</List>"
                + _line("MsgSend %ADT [OB_IN]"),
            ),
        )
        + _line("Catch", _line("MsgSend %ADT [OB_OUTER]")),
    }
    for name, xml in repros.items():
        yield Shape(f"2526-{name}", "%ADT", (Raw(xml),))


def _seed_shapes() -> Iterator[Shape]:
    """Each review's repros, in the review's own words where the comment gives them."""
    clone = Clone(_ADT, _OUT, 1)
    for markup in (True, False):
        # 9b8f13481 MEDIUM: an inlined call stopped unbinding a handle it passes.
        c = Clone(_ADT, _OUT, 1, markup)
        for body in (
            (Create(_P, 4, markup=markup),),
            (Log(_P, markup),),
            (Off(Create(_P, 4, markup=markup)),),
        ):
            yield Shape(
                f"9b8f13481-medium-{markup}-{len(body)}",
                "%ADT",
                (c, Call(body, " pass %OUT"), SendS(_OUT, "OB_OUT", markup)),
            )
    # 9b8f13481 LOW 2: a clone over a built handle, then a write and a send.
    yield Shape(
        "9b8f13481-low2",
        "%ADT",
        (Create(_NEW, 4), Clone(_ADT, _NEW, 2), Write(_NEW, "W1Z"), SendS(_NEW, "OB_NEW")),
    )
    # 9b8f13481 LOW 4: an unstyled-connective append that maps on the input.
    append = (
        "<Line Data=\"&lt;span class='keyword'&gt;ItemAppend&lt;/span&gt; "
        "&lt;span class='literal'&gt;&quot;x&quot;&lt;/span&gt; "
        "&lt;span class='keyword'&gt;before&lt;/span&gt; "
        "&lt;span class='input-handle'&gt;%ADT&lt;/span&gt;&lt;span class='path'&gt;/PID-8"
        '&lt;/span&gt;"/>'
    )
    yield Shape("9b8f13481-low4", "%ADT", (Raw(append, havoc=False), SendS(_ADT, "OB_IN")))
    # d401cdb5b MEDIUM: name matching missed hyphen, dot, non-ASCII and %-free handles.
    for name in ("%OUT-A", "%OUT.A", "%AUSGANGÄ"):
        h = H(name)
        for passing, body in ((f" pass {name}", (Create(_P, 4),)), ("", (Create(h, 4),))):
            yield Shape(
                f"d401cdb5b-medium-{name}-{bool(passing)}",
                "%ADT",
                (Clone(_ADT, h, 1), Call(body, passing), SendS(h, "OB_OUT")),
            )
    bare_in, bare_out = H("ADT"), H("OUT")
    yield Shape(
        "d401cdb5b-medium-no-percent",
        "ADT",
        (Clone(bare_in, bare_out, 1), Call((Create(bare_out, 4),)), SendS(bare_out, "OB_OUT")),
    )
    yield Shape(
        "d401cdb5b-medium-hyphen-in-a-foreach",
        "%ADT",
        (
            Clone(_ADT, H("%OUT-A"), 1),
            Each((SendS(H("%OUT-A"), "OB_OUT"), Call((Create(_P, 4),), " pass %OUT-A"))),
        ),
    )
    # d401cdb5b LOW 2: a called list's input handle may receive the caller's input.
    yield Shape(
        "d401cdb5b-low2",
        "%ADT",
        (
            Write(_ADT, "W1Z", "/MSH-6"),
            Call((Log(H("%P", "input-handle")), Create(_P, 4))),
            SendS(_ADT, "OB_IN"),
        ),
    )
    # d26545d6f HIGH: a bracketed branch came loose and its body ran unconditionally.
    new_body: tuple[Node, ...] = (Create(_NEW, 4), SendS(_NEW, "OB_NEW"))
    for form in _IF_FORMS:
        yield Shape(
            f"d26545d6f-high-1-{form}",
            "%ADT",
            (If((("If", _ADT, (Log(_P),)), ("Else", None, new_body)), form),),
        )
        yield Shape(
            f"d26545d6f-high-2-{form}",
            "%ADT",
            (If((("If", None, ()), ("ElseIf", _ADT, new_body)), form),),
        )
    for form in _TRY_FORMS:
        yield Shape(f"d26545d6f-high-3-{form}", "%ADT", (Try((Log(_P),), (new_body,), _ERR, form),))
    # The d26545d6f re-cut's own open item (1), pre-existing on main: a Block whose label is a
    # writing statement. Recorded so a change to it is seen; the oracle reads the label as a write.
    yield Shape(
        "d26545d6f-open-1-block-label",
        "%ADT",
        (clone, Block((SendS(_ADT, "OB_IN"),), "MsgTreeCopy %NEW/ to %ADT/", havoc=True)),
    )
    yield Shape(
        "d26545d6f-high-4-plain-sibling",
        "%ADT",
        (If((("If", H("%ADT", "plain"), (Log(_P),)), ("Else", None, new_body)), "sibling"),),
    )
    # The d26545d6f review's call battery (its scratchpad repro2.py): eight spellings, seven call
    # shapes, a send of the clone and a send of the input after each.
    for name in ("%OUT", "%OUT-A", "%OUT.A", "%ÖUT", "OUT", "%out", "％OUT", "%OUT/"):
        h = H(name)
        calls: dict[str, tuple[Node, ...]] = {
            "pass": (Call((Log(_P),), f" pass {name}"),),
            "nopass": (Call((Log(_P),)),),
            "nopass-empty": (Call(()),),
            "rebuild": (Call((Clone(H("%IN", "input-handle"), H("%X"), 9),), f" pass {name}"),),
            "foreach": (Each((Log(_P),), h),),
            "foreach-plain": (Each((Clone(H("%Z"), h, 8),)),),
            "none": (),
        }
        for cname, call in calls.items():
            for tail in (SendS(h, "OB_OUT"), SendS(_ADT, "OB_IN")):
                yield Shape(
                    f"d26545d6f-battery-{name}-{cname}-{tail.dest}",
                    "%ADT",
                    (Write(_ADT, "W1Z", "/MSH-6"), Clone(_ADT, h, 1), *call, tail),
                )
    # A ForEach or a Catch that binds the handle it names, in spellings neither reading sees: no
    # ``%``, markup-free, and an unlisted span class ("handle").
    for over in (H("OUT", "plain"), H("%OUT", "plain"), H("OUT"), H("%OUT", "handle")):
        h = H(over.name)
        tag = f"{over.name}-{over.cls or 'span'}"
        yield Shape(
            f"foreach-binds-{tag}",
            "%ADT",
            (Clone(_ADT, h, 1), Each((SendS(h, "OB_LOOP"),), over), SendS(h, "OB_AFTER")),
        )
        yield Shape(
            f"catch-binds-{tag}",
            "%ADT",
            (
                Clone(_ADT, h, 1),
                Try((Log(_P),), ((SendS(h, "OB_CATCH"),),), over),
                SendS(h, "OB_AFTER"),
            ),
        )
    # The wider sweep on seed 4: a <Try> with no @Data holding a nested <Try> element dissolved as
    # if it were the export's branch-group wrapper, so its Catch came loose and the clone in its
    # body read as made on every path.
    yield Shape(
        "nested-try-is-not-a-wrapper",
        "%ADT",
        (
            Block((Try((Try((Log(_P),), ((Log(_P),),)), Clone(_ADT, _OUT, 1)), ((Log(_P),),)),)),
            SendS(_OUT, "OB_OUT"),
        ),
    )
    # From the narrowing rounds, kept as seeds: what a ForEach or Catch line may bind mattered most
    # for the INPUT before the first bind, since a loop that rebinds it, then a clone of it, would
    # copy the message that arrived. Under the whole-list gate any ForEach or Catch closes the gate.
    for name in ("ADT", "%ADT", "%adt"):
        for cls in ("", "plain", "verbless", "variable", "literal", "handle"):
            over = H(name, cls)
            form = "elem" if cls == "verbless" else "line"
            after: tuple[Node, ...] = (
                Clone(_ADT, _OUT, 1),
                SendS(_OUT, "OB_OUT"),
                SendS(_ADT, "OB_IN"),
            )
            yield Shape(
                f"input-rebound-by-foreach-{name}-{cls or 'span'}",
                "%ADT",
                (Each((Log(_P),), over, form), *after),
            )
            if cls not in ("verbless",):
                yield Shape(
                    f"input-rebound-by-catch-{name}-{cls or 'span'}",
                    "%ADT",
                    (Try((Log(_P),), ((Log(_P),),), over, "wrapper"), *after),
                )
    # The HIGH with msg in the loose branch: step 1 kept that send under its placeholder.
    in_sent: tuple[Node, ...] = (SendS(_ADT, "OB_IN"),)
    for form in _IF_FORMS:
        yield Shape(
            f"d26545d6f-high-msg-1-{form}",
            "%ADT",
            (If((("If", _ADT, (Log(_P),)), ("Else", None, in_sent)), form),),
        )
        yield Shape(
            f"d26545d6f-high-msg-2-{form}",
            "%ADT",
            (If((("If", None, ()), ("ElseIf", _ADT, in_sent)), form),),
        )
    for form in _TRY_FORMS:
        yield Shape(
            f"d26545d6f-high-msg-3-{form}", "%ADT", (Try((Log(_P),), (in_sent,), _ERR, form),)
        )
    # The code review of this branch (round 2): shapes that passed the guard as it then was.
    new_sent: tuple[Node, ...] = (Create(_NEW, 4), SendS(_NEW, "OB_NEW"))
    for value in ("1", "on"):
        yield Shape(
            f"review-disabled-catch-{value}",
            "%ADT",
            (Try((Log(_P), Orphan("Catch", new_sent, value)), ()),),
        )
        yield Shape(
            f"review-disabled-matching-{value}",
            "%ADT",
            (Case((Orphan("Matching", new_sent, value),), ((Log(_P),),)),),
        )
        yield Shape(
            f"review-disabled-else-{value}",
            "%ADT",
            (If((("If", None, (Log(_P), Orphan("Else", new_sent, value))),)),),
        )
    yield Shape(
        "review-exit-then-build-and-send",
        "%ADT",
        (Log(_ADT), Exit(), Create(_OUT, 4), SendS(_OUT, "OB_OUT")),
    )
    yield Shape("review-nested-line", "%ADT", (Nested(new_sent),))
    for form in _IF_FORMS[1:]:
        yield Shape(
            f"review-disabled-if-line-{form}",
            "%ADT",
            (If((("If", None, (Log(_P),)), ("Else", None, (SendS(_ADT, "OB_IN"),))), form, 0),),
        )
    yield Shape(
        "review-verbless-foreach",
        "%ADT",
        (
            Create(_OUT, 4),
            Each((SendS(_OUT, "OB_LOOP"),), H("OUT", "verbless")),
            SendS(_OUT, "OB_AFTER"),
        ),
    )
    label = _leaf_data(Clone(_NEW, _OUT, 9), "%ADT")
    assert label is not None
    yield Shape(
        "review-block-label-writes",
        "%ADT",
        (Create(_OUT, 4), Block((SendS(_OUT, "OB_OUT"),), label, havoc=True)),
    )
    for cls in ("variable", "literal"):
        yield Shape(
            f"review-foreach-span-class-{cls}",
            "%ADT",
            (
                Clone(_ADT, _OUT, 1),
                Each((SendS(_OUT, "OB_LOOP"),), H("OUT", cls), "line"),
                SendS(_OUT, "OB_AFTER"),
            ),
        )
    # The Lander's QA of db8873d19e (PR 1900): a ForEach or Catch naming the clone in a span whose
    # class says it is not a handle, or with a path that may still mean the whole tree.
    for cls in ("variable", "literal", "numeral", "description", "comment", "detail", "rootish"):
        over = H("%OUT", cls)
        yield Shape(
            f"lander-db8873d19e-foreach-{cls}",
            "%ADT",
            (Clone(_ADT, _OUT, 1), Each((Log(_P),), over, "line"), SendS(_OUT, "OB_OUT")),
        )
        if cls != "rootish":
            yield Shape(
                f"lander-db8873d19e-catch-{cls}",
                "%ADT",
                (
                    Clone(_ADT, _OUT, 1),
                    Try((Log(_P),), ((Log(_P),),), over, "wrapper"),
                    SendS(_OUT, "OB_OUT"),
                ),
            )
        # And the same span ahead of the first bind, naming the input.
        yield Shape(
            f"lander-db8873d19e-input-{cls}",
            "%ADT",
            (Each((Log(_P),), H("%ADT", cls), "line"), Clone(_ADT, _OUT, 1), SendS(_OUT, "OB_OUT")),
        )
    # The code review of this branch, round 3: what may stop the list before a top-level build.
    stops: dict[str, Node] = {
        "unsure-exit": Off(Exit(), "on"),
        "exit-in-if": If((("If", None, (Exit(),)),)),
        "unsure-if-with-exit": Off(If((("If", None, (Exit(),)),)), "on"),
        "loopexit-in-if": If((("If", None, (LoopExit(),)),)),
        "loopexit-in-try": Try((LoopExit(),), ((Log(_ADT),),)),
        "bare-call": Call((), "", inlined=False),
        "bodyless-unknown": Unknown(()),
        "exit-in-a-branch-of-a-branch": If(
            (("If", None, (Log(_ADT),)), ("Else", None, (Orphan("ElseIf", (Exit(),)),))),
            "wrapper",
        ),
        "flat-open": FlatOpen(()),
        "stray-branch": Each((Orphan("Matching", (Log(_ADT),)),)),
    }
    for name, stop in stops.items():
        yield Shape(f"review-r3-{name}", "%ADT", (Log(_ADT), stop, *new_sent))
        yield Shape(
            f"review-r3-{name}-after-a-bind", "%ADT", (Clone(_ADT, _OUT, 1), stop, *new_sent)
        )
    yield Shape("review-r3-disabled-list", "%ADT", (Log(_ADT), OffList(new_sent)))
    yield from _switched_off_wrapper_repros()
    yield Shape("review-r3-flat-open-body", "%ADT", (Log(_ADT), FlatOpen(new_sent)))
    yield Shape(
        "review-r3-block-span-label",
        "%ADT",
        (
            Block((), _span("block", "MsgTreeCopy %NEW/ to %ADT/"), havoc=True),
            Clone(_ADT, _OUT, 1),
            SendS(_OUT, "OB_OUT"),
        ),
    )
    # The existing hostile spellings, each cloned, called over and sent.
    for name in ("%OUT-", "%ÄÖ-ß.x", "%OUT(1)", "%OUT;A", "%_", "%1OUT"):
        h = H(name)
        yield Shape(
            f"hostile-{name}",
            "%ADT",
            (Clone(_ADT, h, 1), SendS(h, "OB_BEFORE"), Call((Log(_P),)), SendS(h, "OB_AFTER")),
        )
    yield from _round3_shapes()
    yield from _gate_review_shapes()
    yield from _label_statement_shapes()
    # The Lander's QA of db8873d19e, pre-existing on main: a line between an If and its Else.
    for between in (
        "<Line/>",
        '<Line Comment="note"/>',
        _line(_leaf_data(Log(_ADT), "%ADT") or ""),
    ):
        yield Shape(
            f"lander-db8873d19e-line-between-if-and-else-{len(between)}",
            "%ADT",
            (
                Raw(
                    '<If><List><Line Data="If (x)"><List>'
                    + _line(_leaf_data(Log(_ADT), "%ADT") or "")
                    + "</List></Line>"
                    + between
                    + '<Line Data="Else"><List>'
                    + _line(_leaf_data(SendS(_ADT, "OB_IN"), "%ADT") or "")
                    + "</List></Line></List></If>"
                ),
            ),
        )


def _round3_shapes() -> Iterator[Shape]:
    """The report-only review of 6fa49a9d5 (round 3 of the differential-guard pass): seven fail-open
    shapes that passed the guard as it then was, in the review's own spellings. Each spoils the
    allow-list except the write after a send, which the gate admits and :class:`_Binder` declines."""
    log_adt = _line(f"{_kw('MsgLog')} {_hs(_ADT, '%ADT')}")
    send_in = _line(f"{_kw('MsgSend')} {_hs(_ADT, '%ADT')} to connection {_lit('OB_IN')}")
    new_sent: tuple[Node, ...] = (Create(_NEW, 4), SendS(_NEW, "OB_NEW"))
    out = H("%OUT")

    def raw_line(data: str) -> Raw:
        return Raw(_line(data), havoc=False)

    try_el = Raw("<Try><List>" + log_adt + "</List></Try>", havoc=False)
    if_el = Raw('<If Data="If (x = &quot;1&quot;)"><List>' + log_adt + "</List></If>", havoc=False)
    shapes: dict[str, tuple[Node, ...]] = {
        # (1) a loose Catch or Matching line after its construct
        "C-flat-catch": (try_el, raw_line("Catch"), *new_sent),
        "C-flat-else": (if_el, raw_line("Else"), *new_sent, raw_line("EndIf")),
        "C-flat-if-else": (raw_line('If (x = "1")'), raw_line("Else"), *new_sent),
        "flat-choosefrom": (raw_line("ChooseFrom (x)"), raw_line('Matching "A"'), *new_sent),
        "flat-while": (raw_line(_kw("While") + ' (x = "1")'), *new_sent, raw_line("EndWhile")),
        "own-tag-catch": (
            Raw(
                "<Try>"
                + _line("Try", log_adt)
                + '<Try Data="Catch"><List>'
                + send_in
                + "</List></Try></Try>",
                havoc=False,
            ),
        ),
        "own-tag-matching": (
            Raw(
                "<Case>"
                + _line("ChooseFrom (x)", log_adt)
                + '<Case Data="Matching &quot;A&quot;"><List>'
                + send_in
                + "</List></Case></Case>",
                havoc=False,
            ),
        ),
        "split-list-wrapper": (
            Raw(
                "<If><List>"
                + _line('If (x = "1")', log_adt)
                + "</List><List>"
                + _line("Else", send_in)
                + "</List></If>",
                havoc=False,
            ),
        ),
        # (2) a statement the import cannot read, which never stopped binding
        "B-split-exit": (Log(_ADT), raw_line(_kw("ActionList") + _kw("Exit")), *new_sent),
        "B-unread-verb": (
            Log(_ADT),
            Raw(_line(_kw("MsgDiscard") + " " + _hs(_ADT, "%ADT")), havoc=True),
            *new_sent,
        ),
        "B-after-bind": (
            Create(out, 4),
            raw_line(_kw("ActionList") + _kw("Exit")),
            Create(_NEW, 5),
            SendS(_NEW, "OB_NEW"),
        ),
        # (3) a lowercase verb label
        "label-itemclear-lower": (
            Create(out, 4),
            Block((SendS(out, "OB_OUT"),), "itemclear OUT", True),
        ),
        "label-itemclear-lower-nohavoc": (
            Create(out, 4),
            Block((SendS(out, "OB_OUT"),), "itemclear OUT", False),
        ),
        # (4) a write after a send reaching the sent message (copy-on-Send off, as here)
        "A-write-after-send": (Clone(_ADT, out, 1), SendS(out, "OB_OUT"), Write(out, "W9Z")),
        "A-created-write-after-send": (
            Create(out, 4),
            SendS(out, "OB_OUT"),
            Write(out, "W9Z", "/MSH-10"),
        ),
        "A-write-after-send-then-resend": (
            Clone(_ADT, out, 1),
            SendS(out, "OB_OUT"),
            Write(out, "W9Z"),
            SendS(out, "OB_AGAIN"),
        ),
        # (5) description or comment spans on MsgTreeCopy and MsgCreate
        "clone-description-qualifier": (
            raw_line(
                f"{_kw('MsgTreeCopy')} {_hs(_ADT, '%ADT')}{_span('path', '/')} to "
                f"{_hs(out, '%ADT')}{_span('path', '/')} {_span('description', 'append')}"
            ),
            SendS(out, "OB_OUT"),
        ),
        "create-description-template": (
            raw_line(
                f"{_kw('MsgCreate')} {_hs(out, '%ADT')} as {_lit('ADT^A04')} version "
                f"{_lit('2.5.1')} {_span('description', 'from template T')}"
            ),
            SendS(out, "OB_OUT"),
        ),
        "create-comment-template": (
            raw_line(
                f"{_kw('MsgCreate')} {_hs(out, '%ADT')} as {_lit('ADT^A04')} version "
                f"{_lit('2.5.1')} {_span('comment', 'from template T')}"
            ),
            SendS(out, "OB_OUT"),
        ),
        # (6) an unread attribute on a statement line
        "enabled-false": (
            Log(_ADT),
            Raw(
                _line(_leaf_data(Create(_NEW, 4), "%ADT") or "").replace(
                    "<Line ", '<Line Enabled="false" ', 1
                ),
                havoc=False,
            ),
            Raw(
                _line(_leaf_data(SendS(_NEW, "OB_NEW"), "%ADT") or "").replace(
                    "<Line ", '<Line Enabled="false" ', 1
                ),
                havoc=False,
            ),
        ),
        # (7) a //ADT path
        "foreach-double-slash": (
            raw_line(f"{_kw('ForEach')} {_hs(_ADT, '%ADT')}{_span('path', '//ADT')}"),
            Clone(_ADT, out, 1),
            SendS(out, "OB_OUT"),
        ),
        "clone-double-slash": (
            raw_line(
                f"{_kw('MsgTreeCopy')} {_hs(_ADT, '%ADT')}{_span('path', '//ADT')} to "
                f"{_hs(out, '%ADT')}{_span('path', '/')}"
            ),
            SendS(out, "OB_OUT"),
        ),
        # The same review's refusal-text shape after the narrowing.
        "narrow-refusal-text": (
            Clone(_ADT, out, 1),
            If((("If", None, (Log(_P),)),)),
            SendS(out, "OB_OUT"),
            SendS(_ADT, "OB_IN"),
        ),
    }
    for name, nodes in shapes.items():
        yield Shape(f"review-6fa49a9d5-{name}", "%ADT", nodes)


def _gate_review_shapes() -> Iterator[Shape]:
    """The code review of the whole-list gate itself (round 1): a skeleton written outside its MSH
    then sent, statements spelled with other spacing or quoting, literals carrying HL7 delimiters,
    and lists nested deeper than step 1 accepts."""
    out = H("%OUT")
    clone = Clone(_ADT, out, 1)
    send = f"{_kw('MsgSend')} {_hs(out, '%ADT')} to connection {_lit('OB_OUT')}"
    spelled = {
        "no-spaces": f"{_kw('MsgSend')}{_hs(out, '%ADT')}to connection{_lit('OB_OUT')}",
        "double-space": send.replace(" to ", "  to ", 1),
        "nbsp": send.replace("to connection", "to connection"),
        "line-separator": send.replace("to connection", "to connection"),
        "double-quoted-class": send.replace("class='keyword'", 'class="keyword"'),
        "leading-space": " " + send,
    }
    for name, data in spelled.items():
        yield Shape(f"gate-review-send-{name}", "%ADT", (clone, Raw(_line(data), havoc=False)))
    spaced_clone = (
        f"{_kw('MsgTreeCopy')} {_hs(_ADT, '%ADT')} {_span('path', '/')} to "
        f"{_hs(out, '%ADT')} {_span('path', '/')}"
    )
    yield Shape(
        "gate-review-clone-space-before-path",
        "%ADT",
        (Raw(_line(spaced_clone), havoc=False), SendS(out, "OB_OUT")),
    )
    yield Shape(
        "gate-review-skeleton-write-then-send",
        "%ADT",
        (Create(out, 4), Write(out, "W7Z", "/PID-8"), SendS(out, "OB_OUT")),
    )
    for value in ("A|B", "a\\F\\b", "x^y", "q~r", "t&u"):
        yield Shape(
            f"gate-review-delimiter-{value!r}",
            "%ADT",
            (clone, Write(out, value), SendS(out, "OB_OUT")),
        )
    # Round 2 of the same review: a label read as prose, and a path annotation or spelling.
    for label in ("Section", "While x", "raisesalert", "Raisesalert", "endif", "exit"):
        yield Shape(
            f"gate-review-label-{label}",
            "%ADT",
            (clone, Block((SendS(out, "OB_OUT"),), label, havoc=True)),
        )
    for path in ("/PID-8 (replace all)", "/PID-3 (2)", "/PID-5.1", "/MSH-6 (Receiving Facility)"):
        for verb in ("ItemCopy", "ItemAppend", "ItemClear"):
            yield Shape(
                f"gate-review-path-{verb}-{path}",
                "%ADT",
                (clone, Write(out, "W8Z", path, True, verb), SendS(out, "OB_OUT")),
            )
    # Each write verb over a field already written, on a clone and on msg.
    for target, sent in ((out, "OB_OUT"), (_ADT, "OB_IN")):
        for verb in ("ItemAppend", "ItemClear", "ItemCopy"):
            yield Shape(
                f"gate-review-{verb}-over-a-write-{sent}",
                "%ADT",
                (
                    clone,
                    Write(target, "W1Z"),
                    Write(target, "W2Z", "/PID-8", True, verb),
                    SendS(target, sent),
                ),
            )
    for depth in (12, 34, 40, 49):
        nested: Node = Block((clone, SendS(out, "OB_OUT")))
        for _ in range(depth - 1):
            nested = Block((nested,))
        yield Shape(f"gate-review-nested-{depth}", "%ADT", (nested,))


#: A construct, and a branch marker a ``<Line>`` after it carries as its sibling.
_SIBLING_PAIRS = (
    ("if-else", '<If Data="If (x)"><List/></If>', "Else"),
    ("if-elseif", '<If Data="If (x)"><List/></If>', "ElseIf (y)"),
    ("try-catch", "<Try><List/></Try>", "Catch"),
    ("case-matching", '<Case Data="ChooseFrom (x)"><List/></Case>', 'Matching "M0"'),
)
_FILLED = '<Line Data="ItemClear %ADT/PID-20"/>'
#: Wrappers between such a pair, nested. ``{S}`` is where one carries a statement. A ``filled``
#: wrapper holds a statement of its own, which orphans the branch on main already.
_NESTED_WRAPPERS = {
    "side-by-side": "<List{S}/><Actions{S}/>",
    "inner-of-2": "<List><List{S}/></List>",
    "both-of-2": "<List{S}><List{S}/></List>",
    "all-of-3": "<List{S}><Actions{S}><List{S}/></Actions></List>",
    "innermost-of-3": "<List><List><List{S}/></List></List>",
    "middle-of-3": "<List><List{S}><List/></List></List>",
    "outermost-of-3": "<Actions{S}><List><List/></List></Actions>",
    "filled-one": f"<List{{S}}>{_FILLED}</List>",
    "filled-inner-of-2": f"<List><List{{S}}>{_FILLED}</List></List>",
    "filled-outer-of-2": f"<List{{S}}><List>{_FILLED}</List></List>",
    "filled-beside-the-inner-of-2": f"<List>{_FILLED}<List{{S}}/></List>",
}
_CONTAINER_TAGS = ("Block", "Call", "Case", "Foreach", "If", "Loop", "Try")
#: Every tag the #2632 seeds put a statement on: each container, an unmodelled tag, a list wrapper.
_CARRIER_TAGS = (*_CONTAINER_TAGS, "Switch", "Actions")
_STATEMENT_VERBS = (
    "ItemAppend",
    "ItemClear",
    "ItemCopy",
    "MsgCreate",
    "MsgLog",
    "MsgSend",
    "MsgTreeCopy",
)


def _label_statement_shapes() -> Iterator[Shape]:
    """BACKLOG #2632: a statement in the ``@Data`` of an element that is not a ``<Line>``. Each of
    the seven container tags, an unmodelled tag and a list wrapper carries one. The random shapes
    put one on a ``<Block>`` only, and only ever a ``MsgTreeCopy``, so without these seeds a change
    to the rule for another tag, another verb, or a verb the exporter styled as a keyword, would
    pass the guard untested."""
    out = H("%OUT")
    clone = _leaf_data(Clone(_ADT, out, 1), "%ADT")
    write = _leaf_data(Write(_ADT, "W3Z"), "%ADT")
    send = _leaf_data(SendS(_ADT, "OB_LABEL"), "%ADT")
    # A verb outside the importer's table, styled as a keyword: a statement on a Block alone.
    merge = _leaf_data(Unread("merge", _NEW, _ADT), "%ADT")
    assert clone is not None and write is not None and send is not None and merge is not None

    def carrying(tag: str, data: str, body: tuple[Node, ...] = ()) -> Raw:
        return Raw(f'<{tag} Data="{_esc(data)}"><List>{_render(body, "%ADT")}</List></{tag}>')

    for tag in _CARRIER_TAGS:
        yield Shape(f"2632-{tag}-clone", "%ADT", (carrying(tag, clone), SendS(out, "OB_OUT")))
        yield Shape(f"2632-{tag}-write", "%ADT", (carrying(tag, write), SendS(_ADT, "OB_IN")))
        yield Shape(f"2632-{tag}-send", "%ADT", (carrying(tag, send), SendS(_ADT, "OB_IN")))
        yield Shape(f"2632-{tag}-keyword", "%ADT", (carrying(tag, merge), SendS(_ADT, "OB_IN")))
        yield Shape(
            f"2632-{tag}-clone-over-a-body",
            "%ADT",
            (
                carrying(tag, clone, (Write(out, "W4Z"), SendS(out, "OB_BODY"))),
                SendS(_ADT, "OB_IN"),
            ),
        )
        for verb in _STATEMENT_VERBS:
            for spelling in (verb, verb.lower()):
                yield Shape(
                    f"2632-{tag}-flat-{spelling}",
                    "%ADT",
                    (carrying(tag, f"{spelling} %NEW/ to %ADT/"), SendS(_ADT, "OB_IN")),
                )
    # A wrapper holding a statement, between a construct and the branch marker written after it
    # as a sibling. The adoption must not see the marker: an orphaned branch renders live.
    arm = _render((Write(_ADT, "W5Z", markup=False), SendS(_ADT, "OB_ARM", markup=False)), "%ADT")
    for name, construct, branch in _SIBLING_PAIRS:
        for label, data in (("log", "MsgLog %ADT"), ("clone", clone)):
            between = Raw(construct + carrying("List", data).xml + _line(branch, arm))
            yield Shape(f"2632-List-{label}-before-a-sibling-{name}", "%ADT", (between,))
            # The Lander's hold on PR 1938: the same, with the wrapper nested in others, to a
            # depth of two and three, and the statement on the inner one, the outer, or each.
            for nesting, template in _NESTED_WRAPPERS.items():
                wrappers = template.replace("{S}", f' Data="{_esc(data)}"')
                nested = Raw(construct + wrappers + _line(branch, arm))
                yield Shape(
                    f"2632-List-{label}-{nesting}-before-a-sibling-{name}", "%ADT", (nested,)
                )
    # The other routes by which a marker comes last in a list a branch is adopted in: a body
    # flattened to that level. And a send label over a construct, whose body main left there.
    if_x, else_arm = _SIBLING_PAIRS[0][1], _line("Else", arm)
    for nesting, template in (("one", "<List{S}/>"), ("two", _NESTED_WRAPPERS["inner-of-2"])):
        wrappers = template.replace("{S}", ' Data="MsgLog %ADT"')
        for route, xml in (
            ("a-branch-group", f"<If>{_line('If (x)', '')}{wrappers}</If>"),
            ("a-line-body", _line("ItemClear %ADT/PID-18", if_x + wrappers)),
            ("a-wrapper-around-the-construct", f"<List>{if_x}{wrappers}</List>"),
        ):
            yield Shape(
                f"2632-List-log-{nesting}-deep-at-the-end-of-{route}",
                "%ADT",
                (Raw(xml + else_arm),),
            )
    for tag in ("Block", "Call"):
        over = carrying(tag, "MsgSend %ADT [OB_LABEL]", (Raw(if_x),))
        yield Shape(f"2632-{tag}-send-over-a-construct", "%ADT", (Raw(over.xml + else_arm),))
    # A construct carrying a statement still adopts its own sibling branch.
    carrier = carrying("If", "MsgLog %ADT")
    yield Shape("2632-If-log-before-its-own-sibling-else", "%ADT", (Raw(carrier.xml + else_arm),))
    # Code review of the repair: the shape of the tree is decided in two more places.
    log_wrapper = '<List Data="MsgLog %ADT"/>'
    for name, construct, branch in _SIBLING_PAIRS:
        # A branch marker written in the construct's own list, holding nothing but such a wrapper.
        # It must still open its branch: what follows it is dead until the condition is written.
        inside = construct.replace(
            "<List/>", f"<List>{_FILLED}{_line(branch, log_wrapper)}{arm}</List>"
        )
        yield Shape(f"2632-List-log-in-a-bare-{name}-marker", "%ADT", (Raw(inside),))
        # A label demoted from a call, or a send off a Line, inside an element with no
        # ``@Data``. Whether that element is a branch-group is read from the kind it had on
        # main.
        after = _line(branch, arm)
        for outer, tag, data in (
            ("Call", "Call", "MsgLog %ADT"),
            ("Block", "Call", "MsgLog %ADT"),
            ("Block", "Block", "MsgSend %ADT [OB_LABEL]"),
        ):
            group = f'<{outer}><{tag} Data="{_esc(data)}"/>{construct}</{outer}>'
            yield Shape(
                f"2632-{tag}-{data[:6]}-in-a-bare-{outer}-before-a-{name}",
                "%ADT",
                (Raw(group + after),),
            )
    # Code review of the repair, round 2. A send label beside a send the render never reaches:
    # main does not render a branch held by another branch. Demoting the label takes away the
    # handler's only visible send, and the handler must not fall back to the closing
    # ``return Send``, which would deliver the unrendered one for every message.
    opener = _esc('Matching "M0"')
    held = _line('Matching "M0"') + _line("MsgSend %ADT [OB_HIDDEN]")
    hidden = f'<Case><Block Data="{opener}">{held}</Block>'
    for tag in ("Block", "Call"):
        label = f'<{tag} Data="MsgSend %ADT [OB_LABEL]"/>'
        yield Shape(
            f"2632-{tag}-send-beside-a-send-main-never-renders",
            "%ADT",
            (Raw(hidden + label + "</Case>"),),
        )
    # The Lander's second hold on PR 1938: a send off a Line that main REFUSES, or ends on the
    # ``return None`` that says no destination was named. The head must be no quieter. Every
    # seed above puts the input's own send there, which main delivers, so none of them could
    # show a refusal that went. ``%OUT`` is never copied into here, so main refuses its send.
    refused = _leaf_data(SendS(out, "OB_R"), "%ADT")
    assert refused is not None
    unnamed = f"{_kw('MsgSend')} {_hs(out, '%ADT')}"
    catch = _line("Catch") + _render((Write(_ADT, "W6Z", markup=False),), "%ADT")
    for tag in ("Block", "Call"):
        alone = carrying(tag, refused)
        yield Shape(f"2632-{tag}-send-main-refuses", "%ADT", (alone,))
        yield Shape(
            f"2632-{tag}-send-main-refuses-beside-a-send", "%ADT", (alone, SendS(_ADT, "OB_IN"))
        )
        # A Catch must not swallow the refusal: main re-raises it ahead of every Catch.
        tried = Raw(f"<Try><List>{alone.xml}{catch}</List></Try>")
        yield Shape(f"2632-{tag}-send-main-refuses-in-a-try", "%ADT", (tried,))
        # Where main DELIVERS it, main has no guard of its own to keep. The refusal needs one.
        delivered = Raw(f"<Try><List>{carrying(tag, send).xml}{catch}</List></Try>")
        yield Shape(f"2632-{tag}-send-in-a-try-main-delivers", "%ADT", (delivered,))
        yield Shape(f"2632-{tag}-send-naming-no-destination", "%ADT", (carrying(tag, unnamed),))
        flat = carrying(tag, "MsgSend %OUT")
        yield Shape(f"2632-{tag}-flat-send-naming-no-destination", "%ADT", (flat,))
        # The same send in a construct's body. main leaves a bare TODO there, so the refusal
        # takes the place of the body's ``pass``, and a ``try`` gains the guard that re-raises it.
        yield Shape(
            f"2632-{tag}-flat-send-naming-no-destination-in-an-if",
            "%ADT",
            (Raw(f'<If Data="If (x)"><List>{flat.xml}</List></If>'),),
        )
        yield Shape(
            f"2632-{tag}-flat-send-naming-no-destination-in-a-try",
            "%ADT",
            (Raw(f"<Try><List>{flat.xml}{catch}</List></Try>"),),
        )
    # A keyword span that does not lead a Block's label, and a table verb that does not lead it:
    # both still read as a label.
    connective = f"Copy patient {_kw('to')} output"
    yield Shape(
        "2632-not-leading-keyword", "%ADT", (carrying("Block", connective), SendS(_ADT, "OB_IN"))
    )
    late = "Step 1: MsgTreeCopy %NEW/ to %ADT/"
    yield Shape("2632-not-leading-verb", "%ADT", (carrying("Block", late), SendS(_ADT, "OB_IN")))


# --- the guard ------------------------------------------------------------------------------------

_SEED = 313
_RANDOM = 1000
_OPEN = 2400
_CHUNKS = 24


def _all_shapes() -> list[Shape]:
    return [
        *_seed_shapes(),
        *_paired_shapes(_SEED),
        *_random_shapes(_SEED, _RANDOM),
        *_open_shapes(_SEED, _OPEN),
    ]


_SHAPES = _all_shapes()


def test_the_battery_is_as_wide_as_it_claims() -> None:
    """Every ordered construct pair at depth 2, every payload, plus the seeds, the random shapes and
    the shapes drawn from the allow-list."""
    pairs = {s.name.rsplit("/", 1)[0] for s in _SHAPES if s.name.count("/") == 2}
    assert len(pairs) == len(_KINDS) ** 2
    assert len(_SHAPES) == len(list(_seed_shapes())) + len(_KINDS) ** 2 * 6 + _RANDOM + _OPEN


def test_open_gate_shapes_are_well_represented() -> None:
    """The guard's own walker finds a large share of the battery fully understood, and on most of
    those the head binds a local, so the oracle checks have real work to do. Measured at the time of
    writing: see ADR 0086."""
    understood = [s for s in _SHAPES if _fully_understood(_render(s.nodes, s.inp))]
    bound = [s for s in understood if "_msg = " in _generate(head, _render(s.nodes, s.inp))[0]]
    assert len(understood) >= 1500
    assert len(bound) >= 1000


def _generate_text(module: Any, text: str) -> _Out:
    try:
        channel = module.parse_package(text)[0]
    except module.CorepointImportError:
        return "", ()
    counts = tuple(module._count_steps(h.steps, in_loop=False) for h in channel.handlers)
    return module.generate_module(channel), counts


_SUB = _render((Create(_OUT, 4), SendS(_OUT, "OB_OUT")), "%ADT")
_CALL = _line(f"{_kw('ActionListCall')} {_lit('Sub')}")
# The three spellings of Lander QA on f0a62ef70a: the attribute, as the XML parser returns it, does
# not spell the verb, and step 1 reads it all the same.
_QA_CALLS = {
    "a-decimal-reference": 'ActionList&#67;all "Sub"',
    "a-hex-reference": 'ActionList&#x43;all "Sub"',
    "an-empty-tag": 'ActionList<b></b>Call "Sub"',
}
# A ``<Call>`` element as step 1 reads the tag: on its local name, in any case.
_CALL_TAGS = {
    "anywhere": "Call",
    "in-lower-case": "call",
    "in-upper-case": "CALL",
    "in-a-namespace": "q:Call",
}


def _calling(
    call: str, condition: str = "If (x)", sub: str = _SUB, *, sub_first: bool = False
) -> str:
    """A package whose list ``Main`` holds the element ``call`` under an ``If``, and whose list
    ``Sub`` is fully understood when it stands alone. ``sub_first`` puts ``Sub`` ahead of ``Main``."""
    main = (
        f'<ActionList Name="Main"><List><If Data="{_esc(condition)}"><List>{call}</List></If>'
        "</List></ActionList>"
    )
    called = f'<ActionList Name="Sub"><List>{sub}</List></ActionList>'
    return f'<Package Name="A">{called + main if sub_first else main + called}</Package>'


def _renders_as_step1(package: str) -> bool:
    return _generate_text(head, package) == _generate_text(step1, package)


@pytest.mark.parametrize(
    "package",
    [
        pytest.param(_calling(_CALL), id="a-list-another-list-calls"),
        pytest.param(_calling(_CALL, sub_first=True), id="a-list-a-later-list-calls"),
        *(
            pytest.param(_calling(_line(data)), id=f"a-call-spelled-with-{name}")
            for name, data in _QA_CALLS.items()
        ),
        *(
            pytest.param(
                f'<Package Name="A" xmlns:q="urn:q"><ActionList Name="Main"><List><{tag} Data="Sub">'
                f'<Actions/></{tag}></List></ActionList><ActionList Name="Sub"><List>{_SUB}</List>'
                "</ActionList></Package>",
                id=f"a-call-tag-{name}",
            )
            for name, tag in _CALL_TAGS.items()
        ),
        pytest.param(
            '<Package Name="A"><ActionList Name="Outer"><List><Loop><List><ActionList Name="Sub">'
            "<List>" + _SUB + "</List></ActionList></List></Loop></List></ActionList></Package>",
            id="a-list-nested-in-a-loop",
        ),
        pytest.param(
            '<Package Name="A"><ActionList Name="Outer"><List><Line><List><ActionList Name="Sub">'
            "<List>" + _SUB + "</List></ActionList></List></Line></List></ActionList></Package>",
            id="a-list-nested-in-a-line",
        ),
        pytest.param(
            '<Foreach><ActionList Name="Sub"><List>' + _SUB + "</List></ActionList></Foreach>",
            id="a-root-that-is-no-package",
        ),
        pytest.param(
            '<Package Name="A" Enabled="false"><ActionList Name="Sub"><List>'
            + _SUB
            + "</List></ActionList></Package>",
            id="an-unread-attribute-on-the-package",
        ),
        pytest.param(
            f'<Package Name="A"><actionlist Name="Sub"><List>{_SUB}</List></actionlist></Package>',
            id="a-list-tag-in-another-case",
        ),
        pytest.param(
            '<Package Name="A" xmlns:q="urn:q"><q:ActionList Name="Sub"><List>'
            + _SUB
            + "</List></q:ActionList></Package>",
            id="a-namespaced-list-tag",
        ),
        pytest.param(
            '<Package Name="A"><Connection Note="ActionListCall Sub"/><ActionList Name="Sub"><List>'
            + _SUB
            + "</List></ActionList></Package>",
            id="a-call-named-outside-every-list",
        ),
        pytest.param(
            '<Package Name="A"><Rules><Call Data="Sub"/></Rules><ActionList Name="Sub"><List>'
            + _SUB
            + "</List></ActionList></Package>",
            id="a-call-tag-outside-every-list",
        ),
    ],
)
def test_the_package_around_a_list_can_close_its_gate(package: str) -> None:
    """The shapes above all sit in one fixed package frame. These do not. A list another list may
    call, before it or after it: by the plain verb, by a verb the attribute does not spell, or by a
    ``<Call>`` tag in any case or namespace. A list nested in another list's construct. A root that
    is no package. An unread attribute on the package. A list whose own tag is in another case or a
    namespace. A call named, or a ``<Call>`` tag, outside every list. Each renders exactly as step 1
    renders it (code review of the gate, round 2, and Lander QA on f0a62ef70a). The control: the
    same list alone in a plain package opens the gate."""
    assert _renders_as_step1(package)
    plain = f'<Package Name="A"><ActionList Name="Sub"><List>{_SUB}</List></ActionList></Package>'
    assert not _renders_as_step1(plain)


# --- a call the attribute does not spell ----------------------------------------------------------
#
# Step 1 reads a verb with the markup stripped, so the attribute need not spell ``ActionListCall``
# for step 1 to read a call (Lander QA on f0a62ef70a; ADR 0086 has the readings). The seeds below
# write ONE character of the verb another way, at every position, in every frame a verb can sit in,
# and a second arm writes several at once. Which of them hide a call is decided by step 1's OWN
# parse of the package: never by the head's gate, and never by a list of spellings.

_CALL_VERBS = (
    "ActionListCall",
    "actionlistcall",
    "ACTIONLISTCALL",
    "Actionlistcall",
    "actionListCall",
)
#: One character of a verb, written so that the attribute no longer spells the verb.
_HIDES: dict[str, Callable[[str], str]] = {
    "decimal": lambda ch: f"&#{ord(ch)};",
    "decimal-padded": lambda ch: f"&#{ord(ch):05d};",
    "decimal-open": lambda ch: f"&#{ord(ch)}",
    "hex": lambda ch: f"&#x{ord(ch):x};",
    "hex-upper": lambda ch: f"&#X{ord(ch):X};",
    "hex-open": lambda ch: f"&#x{ord(ch):x}",
    "empty-tag": lambda ch: f"<b></b>{ch}",
    "void-tag": lambda ch: f"<br/>{ch}",
    "wrapping-tag": lambda ch: f"<i>{ch}</i>",
    "tag-with-attributes": lambda ch: f"<font color='red'>{ch}</font>",
}
#: Where a verb can sit in ``@Data``.
_FRAMES: dict[str, Callable[[str], str]] = {
    "flat": lambda verb: f'{verb} "Sub"',
    "keyword": lambda verb: f"{_kw(verb)} {_lit('Sub')}",
    "keyword-double-quoted": lambda verb: f'<span class="keyword">{verb}</span> {_lit("Sub")}',
    "keyword-after-prose": lambda verb: f"{_span('comment', 'note')} {_kw(verb)} {_lit('Sub')}",
    "keyword-in-a-span": lambda verb: f"{_span('block', _kw(verb))} {_lit('Sub')}",
    # Read whole, ``&#xAc`` is one reference and the verb is gone. Read span by span, it is there.
    "keyword-after-an-open-reference": lambda verb: f"&#x{_kw(verb)} {_lit('Sub')}",
}
#: The element and the attribute key step 1 reads a statement from: ``@Data`` in any case or
#: namespace, on a ``<Line>`` or as a ``<Block>`` label.
_CARRIERS: dict[str, Callable[[str], str]] = {
    "a-line": _line,
    "a-lower-case-key": lambda data: f'<Line data="{_esc(data)}"/>',
    "an-upper-case-key": lambda data: f'<Line DATA="{_esc(data)}"/>',
    "a-namespaced-key": lambda data: f'<Line xmlns:q="urn:q" q:Data="{_esc(data)}"/>',
    "a-block-label": lambda data: f'<Block Data="{_esc(data)}"><List/></Block>',
    "a-line-with-a-body": lambda data: _line(data, ""),
}
#: Calls no cell of the table above reaches: step 1 reads each from the whole value only, because no
#: ``keyword`` span holds a verb. A span cuts the verb, or cuts one reference in two.
_WHOLE_VALUE_CALLS = {
    "a-span-inside-a-flat-verb": "ActionList<span class='x'>C</span>all \"Sub\"",
    "a-reference-a-span-cuts-in-two": "ActionList&#6<span class='x'>7;</span>all \"Sub\"",
}
#: Elements step 1 reads no call from, which name one all the same: in the raw attribute only, in a
#: string step 1 never reads, or in another spelling. The gate is more eager than step 1 on each.
_MENTIONS = {
    "after-an-open-reference": _line('&#xActionListCall "Sub"'),
    "inside-a-tag": _line("<b title='ActionListCall'>note</b>"),
    "as-an-element-tag": '<ActionListCall Data="Sub"/>',
    "as-an-attribute-name": '<Line ActionListCall="Sub"/>',
    "as-the-text-in-an-element": '<Line>ActionListCall "Sub"</Line>',
    "as-the-text-after-an-element": _line("MsgLog %ADT") + 'ActionListCall "Sub"',
    "as-a-span-class": _line(
        f"{_kw('Call')} {_lit('Sub')} {_span('action-list-call-pass', 'pass %ADT')}"
    ),
    "in-another-attribute": '<Line Data="MsgLog %ADT" Comment="ActionListCall Sub"/>',
    "with-underscores": _line('Action_List_Call "Sub"'),
    "with-dots": _line('Action.List.Call "Sub"'),
    "with-a-digit": _line('ActionList2Call "Sub"'),
    "with-a-space": _line('ActionList Call "Sub"'),
}


def _step1_reads_a_call(element: str) -> bool:
    """Whether step 1's own parse of a package holding ``element`` finds a call: the baseline's
    reading."""
    try:
        channel = step1.parse_package(_calling(element))[0]
    except step1.CorepointImportError:
        return False
    stack = [step for handler in channel.handlers for step in handler.steps]
    while stack:
        step = stack.pop()
        if isinstance(step, step1.Control):
            if step.kind == "call":
                return True
            stack.extend((*step.body, *step.branches))
    return False


def _hides_a_call(data: str, carrier: Callable[[str], str] = _line) -> bool:
    """Whether ``data`` does not spell the verb, and step 1 reads a call from it all the same."""
    return "actionlistcall" not in data.lower() and _step1_reads_a_call(carrier(data))


def _closes(element: str) -> bool:
    """Whether a package holding ``element`` renders as step 1, with ``Sub`` after ``Main`` and with
    ``Sub`` before it."""
    return all(_renders_as_step1(_calling(element, sub_first=first)) for first in (False, True))


def _left_open(hidden: list[str], carrier: Callable[[str], str] = _line) -> str:
    """The hidden calls the gate stays open on, as a failure message, or ``""``."""
    failures = [data for data in hidden if not _closes(carrier(data))]
    return "\n".join(failures[:10]) + f"\n... {len(failures)} of {len(hidden)}" if failures else ""


def _one_hidden(frame: str, hide: str) -> list[str]:
    """Each ``@Data`` in ``frame`` with one character of the verb written as ``hide`` writes it."""
    return [
        _FRAMES[frame](verb[:at] + _HIDES[hide](verb[at]) + verb[at + 1 :])
        for verb in _CALL_VERBS
        for at in range(len(verb))
    ]


def _several_hidden(seed: int, count: int) -> list[str]:
    """``count`` values with two to five characters of the verb each written another way."""
    rng = random.Random(seed)
    hides, frames = list(_HIDES.values()), list(_FRAMES.values())
    found: list[str] = []
    for _ in range(count):
        verb = rng.choice(_CALL_VERBS)
        at = set(rng.sample(range(len(verb)), rng.randint(2, 5)))
        hidden = "".join(rng.choice(hides)(ch) if i in at else ch for i, ch in enumerate(verb))
        found.append(rng.choice(frames)(hidden))
    return found


@pytest.mark.parametrize("hide", _HIDES)
@pytest.mark.parametrize("frame", _FRAMES)
def test_a_call_the_attribute_does_not_spell_closes_the_gate(frame: str, hide: str) -> None:
    """Wherever step 1 reads a call the attribute does not spell, the head renders the package as
    step 1 does. Every frame and every way of writing a character hides at least one call, so no
    cell of this table passes by testing nothing."""
    hidden = [data for data in _one_hidden(frame, hide) if _hides_a_call(data)]
    assert hidden, "nothing here hides a call from the attribute, so this cell tests nothing"
    assert not _left_open(hidden)


@pytest.mark.parametrize("carrier", _CARRIERS)
def test_a_hidden_call_closes_the_gate_wherever_step1_reads_data(carrier: str) -> None:
    """Step 1 reads ``@Data`` under a key in any case or namespace, and on a ``<Block>`` as on a
    ``<Line>``. The gate reads every attribute of every element, so it closes on each."""
    carry = _CARRIERS[carrier]
    values = [*_one_hidden("flat", "decimal"), *_one_hidden("keyword", "empty-tag")]
    hidden = [data for data in values if _hides_a_call(data, carry)]
    assert hidden, "step 1 reads no hidden call here, so this carrier tests nothing"
    assert not _left_open(hidden, carry)


@pytest.mark.parametrize("data", _WHOLE_VALUE_CALLS.values(), ids=list(_WHOLE_VALUE_CALLS))
def test_a_call_only_the_whole_value_spells_closes_the_gate(data: str) -> None:
    assert _hides_a_call(data)
    assert _closes(_line(data))


@pytest.mark.parametrize("element", _MENTIONS.values(), ids=list(_MENTIONS))
def test_a_call_step1_does_not_read_still_closes_the_gate(element: str) -> None:
    """The gate reads what step 1 reads AND more: the raw value it always read, every string of
    every element, and the letters alone."""
    assert _generate_text(step1, _calling(element))[0], "step 1 must import the package"
    assert not _step1_reads_a_call(element)
    assert _closes(element)


def test_a_call_hidden_at_several_characters_closes_the_gate() -> None:
    hidden = [data for data in _several_hidden(_SEED, 600) if _hides_a_call(data)]
    assert len(hidden) >= 200
    assert not _left_open(hidden)


def test_a_reference_outside_a_call_leaves_the_gate_open() -> None:
    """The control for the tests above: the same package holding a reference or a tag in a verb
    that is no call still opens the gate for ``Sub``, wherever ``Sub`` sits. So those tests pass
    because the head saw the call, and not because any reference or tag closes every gate."""
    for data in (
        "MsgLo&#103; %ADT",
        "MsgLo<b></b>g %ADT",
        f"&#x{_kw('MsgLog')} {_hs(_ADT, '%ADT')}",
    ):
        assert not _step1_reads_a_call(_line(data))
        for first in (False, True):
            assert not _renders_as_step1(_calling(_line(data), sub_first=first)), data


@pytest.mark.parametrize("spelling", _QA_CALLS.values(), ids=list(_QA_CALLS))
def test_the_f0a62ef70a_markup_call_repro_does_not_fail_open(spelling: str) -> None:
    """Lander QA on f0a62ef70a, as filed: one list calls another under an ``If``, with the verb
    spelled so the attribute does not hold it. The called list builds a message and sends it. Step 1
    refuses that send, and the head must not turn it into a send made for every message."""
    built = _render((Create(_NEW, 4), SendS(_NEW, "OB_NEW")), "%ADT")
    package = _calling(_line(spelling), 'If $FLAG = "1"', built)
    head_src, step1_src = _generate_text(head, package)[0], _generate_text(step1, package)[0]
    assert "raise NotImplementedError" in step1_src
    assert 'Send("OB_NEW", new_msg)' not in head_src
    assert head_src == step1_src


def test_the_walker_tells_the_gate_apart_on_its_own_seeds() -> None:
    """The control for the walker: it accepts a plain clone-write-send and refuses one spoiler of
    each kind, so a walker that accepts everything (or nothing) cannot pass the guard."""
    plain = (Clone(_ADT, _OUT, 1), Write(_OUT, "W1Z"), SendS(_OUT, "OB_OUT"))
    assert _fully_understood(_render(plain, "%ADT"))
    spoiled = [s for s in _round3_shapes() if "write-after-send" not in s.name]
    assert len(spoiled) == 20
    assert not any(_fully_understood(_render(s.nodes, s.inp)) for s in spoiled)


# --- the baseline's label amendment (BACKLOG #2632) -----------------------------------------------

_STATEMENT_WORD = re.compile("|".join(_STATEMENT_VERBS), re.IGNORECASE)
_ANY_TAG = re.compile(r"<[^<>]*>")
_VOCABULARY_CALL = re.compile(r"^\s*(?:set_field|append_to_field|copy_field)\(.*$", re.MULTILINE)


def _may_carry_a_label_statement(xml: str) -> bool:
    """Whether some element's ``@Data`` could be a statement off a ``<Line>``. Written apart from
    the importer and WIDER than its rule on purpose: any element but a ``<Line>``, live or not,
    whose ``@Data`` names one of the seven statement verbs anywhere, or holds a ``keyword`` span."""
    from messagefoundry._vendor.defusedxml.ElementTree import fromstring

    for elem in fromstring(_package(xml)).iter():
        if elem.tag.rsplit("}", 1)[-1].lower() == "line":
            continue
        for key, data in elem.attrib.items():
            if key.rsplit("}", 1)[-1].lower() == "data" and (
                "keyword" in data or _STATEMENT_WORD.search(html.unescape(_ANY_TAG.sub("", data)))
            ):
                return True
    return False


def _unmapped_names(out: _Out) -> list[str]:
    """Every name the summary counts unmapped."""
    return [name for counts in out[1] for name in counts[1]]


def _unmapped(out: _Out) -> int:
    """How many steps the summary counts unmapped."""
    return len(_unmapped_names(out))


def _handler_lines(src: str) -> list[str]:
    """The lines of the generated handler, blank ones left out, its closing ``return`` last. The
    guard wraps every list in one action-list, so a module holds one handler."""
    return [line for line in src.split("@handler")[-1].splitlines() if line]


# The destination a refusal names, as the render writes it: ``to <name>``, or no name at all.
_REFUSED_TO = re.compile(r'raise NotImplementedError\("Corepoint import: \S+ (?:to ([^:"]+)|\()')
_TODO = re.compile(r"#\s*TODO: Corepoint (\S+)")


def _loud(src: str) -> Counter[tuple[int, str]]:
    """Every send and every refusal in ``src``, as ``(indent, destination)``. A refusal of a send
    stands for that send, so the two share a key. One at the handler's own level acts on every
    message; the same line one level in is dead until someone writes the condition. Keyed by the
    destination too, so a send that goes cannot hide behind a refusal gained elsewhere. That
    holds for a send that names a destination. Every refusal naming none shares one key at its
    indent, so one of those can still hide behind another."""
    loud: Counter[tuple[int, str]] = Counter((indent, dest) for indent, dest, _ in _live_sends(src))
    for line in src.splitlines():
        if _REFUSAL.match(line):
            named = _REFUSED_TO.search(line)
            loud[(len(line) - len(line.lstrip()), named.group(1) or "" if named else "")] += 1
    return loud


def _swallowed(lines: Sequence[str]) -> int:
    """How many ``try`` blocks hold a refusal and open on a handler other than the guard that
    re-raises it. Every Catch renders as ``except Exception:``, which would catch the refusal and
    run the Catch body in its place: a delivery, or a silent filter."""
    count = 0
    for at, line in enumerate(lines):
        if line.strip() != "try:":
            continue
        indent = len(line) - len(line.lstrip())
        body: list[str] = []
        for later in lines[at + 1 :]:
            if len(later) - len(later.lstrip()) <= indent:
                count += any(map(_REFUSAL.match, body)) and not later.lstrip().startswith(
                    "except NotImplementedError:"
                )
                break
            body.append(later)
    return count


def _todos(lines: Sequence[str]) -> Counter[tuple[int, str]]:
    """Every ``# TODO`` marker, as ``(indent, the word it names)``."""
    return Counter(
        (len(line) - len(line.lstrip()), m.group(1))
        for line in lines
        if (m := _TODO.search(line)) is not None
    )


def _quieter(was: _Out, now: _Out) -> list[str]:
    """Every way ``now`` is QUIETER than ``was``, the tree its caller compares against
    (``step1_unlabelled``, or ``step1_labelled`` for the #313 scan amendment). It must be none. The rule (ADR 0086 §2(b.4)):

    (b) where main sends or refuses, ``now`` sends or refuses, at the same indent and to the same
        destination (:func:`_loud`). No ``try`` swallows a refusal main's does not
        (:func:`_swallowed`), and the handler's closing ``return`` is main's line. A refusal sends
        the message to ERROR. With a comment in its place the handler returns an empty list or
        ``None``, and the message is FILTERED with nothing said.
    (c) what main counted unmapped is still counted, name for name, and every ``# TODO`` main
        writes is still written, at its indent and naming the same word.

    LOUDER is allowed, and is the whole of what the amendment does: a delivery that becomes a
    refusal, a mapped step that becomes a counted TODO. Live code it must not add is clause (a),
    which :func:`_breaches` reads."""
    if bool(was[0]) != bool(now[0]):
        return ["(refusal) one of the two refuses the whole list, and the other renders it"]
    if not was[0]:
        return []
    old, new = _handler_lines(was[0]), _handler_lines(now[0])
    found: list[str] = []
    lost = _loud(was[0]) - _loud(now[0])
    if lost:
        found.append(f"(b) a send or a refusal of main's is gone: {sorted(lost)}")
    if _swallowed(new) > _swallowed(old):
        found.append("(b) a Catch swallows a refusal")
    if new[-1] != old[-1]:
        found.append(f"(b) the handler ends on {new[-1]!r} where main ends on {old[-1]!r}")
    uncounted = Counter(_unmapped_names(was)) - Counter(_unmapped_names(now))
    if uncounted:
        found.append(f"(c) main counts {sorted(uncounted)} unmapped, and this does not")
    unwritten = _todos(old) - _todos(new)
    if unwritten:
        found.append(f"(c) a TODO main writes is gone: {sorted(unwritten)}")
    return found


# A line that may change where the counts do not: a comment, a refusal, the guard that
# re-raises a refusal with its bare ``raise``, and the ``pass`` of a body that held no code.
_QUIET_LINE = re.compile(
    r"\s*(?:#|raise NotImplementedError\(|except NotImplementedError:|raise$|pass$)"
)


def _breaches(xml: str, was: _Out, now: _Out) -> list[str]:
    """Every way ``now`` breaks the bound on what BACKLOG #2632 may change, against ``was``, the
    tree it loads onto (``step1_unlabelled``).

    It changes a list only when an element in it may carry a statement off a ``<Line>``, by a
    reading written apart from the rule and wider than it. And where it changes a list:

    (a) it adds no live send, inline or in the closing ``return``, and no vocabulary call;
    (b), (c) it is never quieter than main: see :func:`_quieter`.

    It then counts at least one more step unmapped, with the marker's reason in the module. The
    exception is a list whose counts stay as they were: a statement under a ``@Disabled``
    ancestor, one on an unmodelled tag beside no send the scan reads, or a send off a ``<Line>``
    that main already counted unmapped. There only comment lines and refusals change, with
    what a refusal brings: the guard that re-raises it ahead of a Catch, and the loss of a
    ``pass`` its body no longer needs (:data:`_QUIET_LINE`)."""
    if now == was:
        return []
    found: list[str] = []
    if not _may_carry_a_label_statement(xml):
        found.append("(rule) no element here may carry a statement off a Line")
    if Counter(_live_sends(now[0])) - Counter(_live_sends(was[0])):
        found.append("(a) a live send main does not make")
    if Counter(_trailing_sends(now[0])) - Counter(_trailing_sends(was[0])):
        found.append("(a) a closing return that delivers where main's does not")
    if Counter(_VOCABULARY_CALL.findall(now[0])) - Counter(_VOCABULARY_CALL.findall(was[0])):
        found.append("(a) a vocabulary call main does not make")
    found.extend(_quieter(was, now))
    if _unmapped(now) > _unmapped(was):
        if step1._LABEL_STATEMENT_WHY not in now[0]:
            found.append("(reason) one more step is unmapped, and no marker says why")
        return found
    was_lines, now_lines = Counter(was[0].splitlines()), Counter(now[0].splitlines())
    changed = (was_lines - now_lines) + (now_lines - was_lines)
    if now[1] != was[1] and not _only_more_disabled(xml, was, now):
        found.append("(counts) the counts change, and no more is unmapped")
    if not all(map(_QUIET_LINE.match, changed)):
        found.append("(code) more than comment lines and refusals change")
    return found


def _only_more_disabled(xml: str, was: _Out, now: _Out) -> bool:
    """Whether the counts differ only by more steps counted disabled, in a list holding a disabled
    wrapper. A statement the rule marks inside one is switched off with the rest of it, so it is
    counted disabled rather than unmapped (BACKLOG #2526): with nothing of the wrapper beside it,
    it is a disabled step of its own."""
    if not _holds_a_disabled_wrapper(xml) or len(was[1]) != len(now[1]):
        return False
    return all(a[:2] == b[:2] and a[2] <= b[2] for a, b in zip(was[1], now[1], strict=True))


def _bound(name: str, xml: str) -> tuple[bool, list[str]]:
    """Whether the label amendment's tree (``step1_labelled``) renders the list ``xml`` otherwise
    than ``step1_unlabelled`` does, and every way it breaks the bound of :func:`_breaches`. The
    #313 scan amendment on top of it is bounded against ``step1_labelled``, by
    :func:`_scan_313_breaches`.

    The head is held to the same bound, against the same tree, wherever the gate is
    closed and it renders otherwise than ``step1``. On the battery that is what the head-equals-baseline check already implies. On a list
    drawn with no grammar that the gate declines, this arm compares the head's render with main,
    and :func:`_structure_moved` compares the shape of its tree. A fully understood list takes
    the step 2 path, and neither reads the head there. On the battery the oracle checks it; on a
    raw list the gate opens, nothing here compares the head."""
    was, now = _generate(step1_unlabelled, xml), _generate(step1_labelled, xml)
    broken = [f"{name}: the amended baseline: {b}" for b in _breaches(xml, was, now)]
    # The head's own output is judged only where it is not the baseline's. The label amendment was
    # just judged, and the #313 scan amendment on top of it has its own bound
    # (test_the_scan_amendment_is_never_quieter).
    if not _fully_understood(xml) and (ahead := _generate(head, xml)) != _generate(step1, xml):
        broken += [f"{name}: the head: {b}" for b in _breaches(xml, was, ahead)]
    return now != was, broken


def _amendment_changes(shape: Shape) -> bool:
    """Whether the amended baseline renders ``shape`` otherwise than ``step1_unlabelled`` does,
    having checked that the change is one the amendment may make: see :func:`_bound`."""
    changes, broken = _bound(shape.name, _render(shape.nodes, shape.inp))
    assert not broken, "\n".join(broken)
    return changes


def _assert_within_the_bound(shapes: Sequence[tuple[str, str]]) -> None:
    broken: list[str] = []
    for name, xml in shapes:
        broken.extend(_bound(name, xml)[1])
    assert not broken, "\n".join(broken[:20]) + f"\n... {len(broken)} in all"


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_the_amendment_changes_only_a_list_holding_a_statement_off_a_line(chunk: int) -> None:
    """This test bounds what the label amendment may change, against the tree it loads onto
    (``step1_unlabelled``): see :func:`_bound`. Over the battery here,
    and over the lists drawn with no grammar in ``test_no_raw_list_is_quieter_than_main``."""
    _assert_within_the_bound(
        [(shape.name, _render(shape.nodes, shape.inp)) for shape in _SHAPES[chunk::_CHUNKS]]
    )


def test_the_amendment_reaches_every_seed_written_for_it() -> None:
    """The bound above is not vacuous: the seed that recorded the defect changes, and so does every
    statement on every carrier tag. Three kinds of seed must NOT change, or the rule is wider than
    it says: a keyword-styled verb outside the table anywhere but on a ``<Block>`` or a list
    wrapper, a keyword span that does not lead a Block's label, and a table verb that does not
    lead it."""
    assert {tag.lower() for tag in _CONTAINER_TAGS} == set(head._CONTAINER_KIND_BY_TAG)
    assert {verb.lower() for verb in _STATEMENT_VERBS} == head._STATEMENT_VERBS
    recorded = next(s for s in _SHAPES if s.name == "d26545d6f-open-1-block-label")
    assert _amendment_changes(recorded)
    for shape in _label_statement_shapes():
        _, tag, kind = shape.name.split("-", 2)
        expected = tag in ("Block", "Actions") if kind == "keyword" else tag != "not"
        assert _amendment_changes(shape) is expected, shape.name


#: A line carrying the refusal of a send where nothing is held, whose text #313 shortened.
_NOT_HELD = re.compile(r"^.*no handle in this action-list is known to be msg.*$", re.MULTILINE)


def _scan_313_breaches(xml: str, was: _Out, now: _Out) -> list[str]:
    """Every way the #313 scan amendment (``step1``) breaks its bound against the tree it loads
    onto (``step1_labelled``). It changes only a list holding a copy or a ``MsgCreate`` (read
    wider than the scan, in any attribute and with markup stripped), adds no live send, no
    delivering closing ``return`` and no vocabulary call, and is never quieter (:func:`_quieter`):
    it may only turn a delivery into a refusal, or a mapped step into a TODO, and (d) not the
    second while a send main made stays live, which would send without that write. Where no more steps
    are unmapped, only comment lines and refusals change, and the counts stay as they were. A
    refusal where nothing is held no longer names a cause, in any list: the rule reads past it."""
    if now == was:
        return []
    found: list[str] = []
    plain = re.sub(r"&lt;.*?&gt;", "", xml)  # the escaped role markup, not the XML around it
    if not re.search(r"msgtreecopy|msgcreate", plain, re.I) and _NOT_HELD.sub(
        "", was[0]
    ) != _NOT_HELD.sub("", now[0]):
        found.append("(rule) the list holds no copy and no MsgCreate")
    live_was, live_now = Counter(_live_sends(was[0])), Counter(_live_sends(now[0]))
    last_was, last_now = Counter(_trailing_sends(was[0])), Counter(_trailing_sends(now[0]))
    calls_was = Counter(_VOCABULARY_CALL.findall(was[0]))
    calls_now = Counter(_VOCABULARY_CALL.findall(now[0]))
    if live_now - live_was:
        found.append("(a) a live send main does not make")
    if last_now - last_was:
        found.append("(a) a closing return that delivers where main's does not")
    if calls_now - calls_was:
        found.append("(a) a vocabulary call main does not make")
    if (calls_was - calls_now) and ((live_now & live_was) or (last_now & last_was)):
        found.append("(d) a write main mapped is a TODO, and a send main made is still live")
    found.extend(_quieter(was, now))
    if _unmapped(now) <= _unmapped(was):
        was_lines, now_lines = Counter(was[0].splitlines()), Counter(now[0].splitlines())
        changed = (was_lines - now_lines) + (now_lines - was_lines)
        if now[1] != was[1]:
            found.append("(counts) the counts change, and no more is unmapped")
        if not all(map(_QUIET_LINE.match, changed)):
            found.append("(code) more than comment lines and refusals change")
    return found


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_the_scan_amendment_is_never_quieter(chunk: int) -> None:
    """BACKLOG #313 added items 1 and 2: the bound of :func:`_scan_313_breaches`, over the battery."""
    broken: list[str] = []
    for shape in _SHAPES[chunk::_CHUNKS]:
        xml = _render(shape.nodes, shape.inp)
        was, now = _generate(step1_labelled, xml), _generate(step1, xml)
        broken.extend(f"{shape.name}: {b}" for b in _scan_313_breaches(xml, was, now))
    assert not broken, "\n".join(broken[:20]) + f"\n... {len(broken)} in all"


_WRITE_ADT = _line(
    f"{_kw('ItemCopy')} {_lit('X')} to {_span('input-handle', '%ADT')}{_span('path', '/MSH-6')}"
)
_SEND_ADT = _line(f"{_kw('MsgSend')} {_span('input-handle', '%ADT')} to connection {_lit('OB_IN')}")
_VERSIONED = " as " + _lit("ADT^A04") + " version " + _lit("2.5")


@pytest.mark.parametrize(
    "statement",
    [
        pytest.param(
            _kw("MsgCreate") + " " + _span("input-handle", "%ADT") + _VERSIONED, id="create"
        ),
        pytest.param(
            _kw("MsgCreate") + " " + _span("other-handle", "%adt") + _VERSIONED, id="case"
        ),
        pytest.param(_kw("MsgCreate") + _VERSIONED, id="create-no-handle"),
        pytest.param(
            _kw("MsgTreeCopy") + " " + _span("other-handle", "%NEW") + _span("path", "/"), id="one"
        ),
        pytest.param(
            _kw("MsgTreeCopy")
            + " "
            + _span("other-handle", "%NEW")
            + _span("path", "/")
            + " to "
            + _span("path", "/"),
            id="copy-no-handle",
        ),
    ],
)
def test_the_scan_amendment_reaches_each_case_it_was_written_for(statement: str) -> None:
    """The bound above is not vacuous, and the battery draws none of these: each list, a write and
    a send of the input after one statement the amendment counts, renders otherwise once it loads,
    within the bound, and the head renders it as the baseline does. A markup-free MsgCreate beside
    role-marked lines is the same case."""
    lists = [_line(statement) + _WRITE_ADT + _SEND_ADT]
    if statement.startswith(_kw("MsgCreate") + " " + _span("input-handle", "%ADT")):
        lists.append(_line('MsgCreate %ADT as "ADT^A04" version "2.5"') + _WRITE_ADT + _SEND_ADT)
    for xml in lists:
        was, now = _generate(step1_labelled, xml), _generate(step1, xml)
        assert was != now, xml
        assert not _scan_313_breaches(xml, was, now), xml
        assert _generate(head, xml) == now, xml
        assert "raise NotImplementedError" in now[0] and 'Send("OB_IN"' not in now[0]


def test_a_markup_free_copy_beside_role_lines_reaches_the_amendment() -> None:
    """The markup-free arm's copy half: a plain MsgTreeCopy into the input beside role-marked lines
    holds nothing once the amendment loads, within the bound, as the head does."""
    xml = '<Line Data="MsgTreeCopy %NEW/ to %ADT/"/>' + _WRITE_ADT + _SEND_ADT
    was, now = _generate(step1_labelled, xml), _generate(step1, xml)
    assert was != now and not _scan_313_breaches(xml, was, now)
    assert _generate(head, xml) == now
    assert 'Send("OB_IN"' not in now[0]


def test_the_scan_bound_sees_each_breach() -> None:
    """The negative control for :func:`_scan_313_breaches`: each clause is red on an output made
    to break it, and green on the amendment's own output for the same list."""
    xml = _line(_kw("MsgCreate") + " " + _span("input-handle", "%ADT") + _VERSIONED)
    xml += _WRITE_ADT + _SEND_ADT
    was, now = _generate(step1_labelled, xml), _generate(step1, xml)
    assert not _scan_313_breaches(xml, was, now)
    send = '    sends.append(Send("OB_X", msg.copy()))  # Corepoint MsgSend\n'
    louder = (now[0].replace("    return sends\n", send + "    return sends\n"), now[1])
    assert any(b.startswith("(a) a live send") for b in _scan_313_breaches(xml, was, louder))
    # The baseline's own refusal, swapped for a comment, is quieter than main's live send.
    quiet = (re.sub(r"raise NotImplementedError\(.*\)", "pass", now[0]), now[1])
    assert any(b.startswith("(b)") for b in _scan_313_breaches(xml, was, quiet))
    # With the counts unchanged, a changed code line and changed counts are each red.
    code = (was[0].replace('"X")', '"Y")'), was[1])
    assert any(b.startswith("(code)") for b in _scan_313_breaches(xml, was, code))
    counts = (was[0], ((was[1][0][0], was[1][0][1], was[1][0][2] + 1),))
    assert any(b.startswith("(counts)") for b in _scan_313_breaches(xml, was, counts))
    plain = _WRITE_ADT + _SEND_ADT
    assert any(b.startswith("(rule)") for b in _scan_313_breaches(plain, was, now))


_SEND_ADT_FLAT = '<Line Data="MsgSend %ADT to connection &quot;OB_IN&quot;"/>'
#: Lander hold 7358321278: a markup-free statement the #313 scan reads as replacing a tree it
#: cannot name, then a role-parsed write and a markup-free send of the input.
_LOST_WRITE_LISTS = (
    '<Line Data="MsgCreate %NEW as &quot;ADT^A04&quot;"/>' + _WRITE_ADT + _SEND_ADT_FLAT,
    '<Line Data="MsgTreeCopy %NEW/PID to %SCRATCH/PID"/>' + _WRITE_ADT + _SEND_ADT_FLAT,
)


def _no_flat_send_mutant() -> Any:
    """``step1`` with the markup-free send never seen, so the #313 overwrites narrow beside one."""
    amendments = tuple(
        (found, made.replace("flat_send = True\n", "flat_send = False\n"))
        for found, made in _STEP1_AMENDMENTS
    )
    assert amendments != _STEP1_AMENDMENTS
    return _load_step1("_mefor_corepoint_import_step1_no_flat_send", amendments)


def test_the_scan_bound_sees_a_write_lost_beside_a_live_send() -> None:
    """Clause (d) of :func:`_scan_313_breaches`. Beside a markup-free send, which ``held`` does not
    gate, writes map against main's reading, so both lists of the hold render as main
    in the baseline and in the head. A mutant that never sees that send is red on both, and on
    the battery (23 shapes when written; the lists drawn with no grammar reach it on none)."""
    mutant = _no_flat_send_mutant()
    for xml in _LOST_WRITE_LISTS:
        was = _generate(step1_labelled, xml)
        assert 'set_field(msg, "MSH-6", "X")' in was[0] and 'Send("OB_IN"' in was[0]
        assert _generate(step1, xml) == was
        assert _generate(head, xml) == was
        found = _scan_313_breaches(xml, was, _generate(mutant, xml))
        assert any(b.startswith("(d)") for b in found), found
    for shape in _SHAPES:
        xml = _render(shape.nodes, shape.inp)
        if 'Data="MsgSend' not in xml:
            continue  # a cheap filter for the lists holding a markup-free send
        found = _scan_313_breaches(xml, _generate(step1_labelled, xml), _generate(mutant, xml))
        if any(b.startswith("(d)") for b in found):
            break
    else:
        pytest.fail("no shape of the battery reaches clause (d) on the mutant")


def _obx_at(handle_class: str, handle: str, *, nested: bool) -> str:
    """``<handle>/OBX[$i]``, the index a ``variable`` span, nested in the path span or beside it."""
    if nested:
        return _span(handle_class, handle) + _span("path", "/OBX[" + _span("variable", "$i") + "]")
    path = _span("path", "/OBX[") + _span("variable", "$i") + _span("path", "]")
    return _span(handle_class, handle) + path


_CLONE_OUT = _line(
    f"{_kw('MsgTreeCopy')} {_span('input-handle', '%ADT')}{_span('path', '/')} to "
    f"{_span('other-handle', '%OUT')}{_span('path', '/')}"
)
_SEND_OUT = _line(
    f"{_kw('MsgSend')} {_span('other-handle', '%OUT')} to connection {_lit('OB_OUT')}"
)


@pytest.mark.parametrize(
    "xml",
    [
        *(
            pytest.param(
                _CLONE_OUT
                + _line(
                    f"{_kw('MsgTreeCopy')} {_obx_at('input-handle', '%ADT', nested=nested)} to "
                    f"{_obx_at('other-handle', '%OUT', nested=nested)}"
                )
                + _SEND_OUT,
                id=f"indexed-node-copy-{'nested' if nested else 'beside'}",
            )
            for nested in (False, True)
        ),
        pytest.param(
            '<Line Data="MsgTreeCopy %NEW/ to %SCRATCH/"/>' + _WRITE_ADT + _SEND_ADT,
            id="markup-free-copy-between-other-trees",
        ),
    ],
)
def test_the_scan_amendment_renders_a_copy_replacing_no_held_tree_as_main(xml: str) -> None:
    """The restore half of the #313 scan amendment: a copy into a node inside a handle, an indexed
    one included, and a markup-free copy between two trees neither of which is the input or a clone
    of it, render byte for byte as the tree the amendment loads onto, in the baseline and in the
    head. A markup-free copy into a clone is refused instead, a deliberate change from main."""
    was = _generate(step1_labelled, xml)
    assert _generate(step1, xml) == was
    assert _generate(head, xml) == was
    assert "raise NotImplementedError" not in was[0]


def test_no_raw_list_breaks_the_scan_bound() -> None:
    """The #313 scan amendment over the lists drawn with no grammar: within its bound, and the head
    renders each one the gate declines as the baseline does."""
    broken: list[str] = []
    changed = 0
    for name, xml in _RAW_LISTS:
        was, now = _generate(step1_labelled, xml), _generate(step1, xml)
        changed += was != now
        broken.extend(f"{name}: {b}" for b in _scan_313_breaches(xml, was, now))
        if not _fully_understood(xml) and _generate(head, xml) != now:
            broken.append(f"{name}: the head differs from the baseline")
    assert not broken, "\n".join(broken[:20]) + f"\n... {len(broken)} in all"
    assert changed  # the raw lists reach the amendment


def _skeleton(module: Any, xml: str) -> tuple[Any, ...] | None:
    """The SHAPE of the parsed list, or ``None`` where the import refuses: every construct as
    ``(kind, body, branches)``, every other step as ``"."``. Label markers are left out, and a
    label demoted from a call counts as the kind it had. So this is the tree as main
    sees it. Which construct holds which branch, and which branch marker stands alone as an
    orphan, are both in it."""
    try:
        channel = module.parse_package(_package(xml))[0]
    except module.CorepointImportError:
        return None
    marker = getattr(module, "LabelMarker", ())

    def wrapper_of(step: Any) -> tuple[Any, ...] | None:
        # The disabled wrapper a step is marked from, by the head's field or the baseline's.
        if (off := getattr(step, "off", None)) is not None:
            return off.source, off.label
        return tuple(getattr(step, "wrapped_off", ()))[:2] or None

    def left_out(step: Any) -> bool:
        # A label marker, or the run a disabled wrapper's label markers make with nothing beside
        # them, which names that wrapper as a disabled statement never does.
        if isinstance(step, module.Control) and step.kind == "disabled" and step.body:
            return all(
                isinstance(inner, marker) and wrapper_of(inner) == (step.source_verb, step.detail)
                for inner in step.body
            )
        return isinstance(step, marker)

    def shape(steps: Sequence[Any]) -> tuple[Any, ...]:
        return tuple(
            (
                getattr(step, "demoted_from", "") or getattr(step, "was", "") or step.kind,
                shape(step.body),
                shape(step.branches),
            )
            if isinstance(step, module.Control)
            else "."
            for step in steps
            if not left_out(step)
        )

    return tuple(shape(handler.steps) for handler in channel.handlers)


def _adopted(steps: Sequence[Any]) -> int:
    """How many branches the constructs of a skeleton hold."""
    return sum(
        len(step[2]) + _adopted(step[1]) + _adopted(step[2]) for step in steps if step != "."
    )


def _structure_moved(name: str, xml: str) -> tuple[int, list[str]]:
    """What the label amendment, or the head, changes about the shape of the tree, against the
    tree it loads onto (``step1_unlabelled``). It must change nothing. A statement off a
    ``<Line>`` is marked, and a marker is no statement position. So no branch main adopts is
    orphaned, at any depth, none it orphans is adopted, and no construct appears or goes. The head is held to that wherever the
    gate is closed. A fully understood list takes the step 2 path, which builds its own tree.

    Also says how many branches main adopts in the list: where it adopts none, or refuses the
    list, there is no branch for the amendment to orphan."""
    was = _skeleton(step1_unlabelled, xml)
    modules = [("the amended baseline", step1)]
    if not _fully_understood(xml):
        modules.append(("the head", head))
    moved = [
        f"{name}: {who} parses {now} where main parses {was}"
        for who, module in modules
        if (now := _skeleton(module, xml)) != was
    ]
    return sum(_adopted(handler) for handler in was or ()), moved


_RAW_TAGS = (
    *("List", "Actions", "Line", "Line", "Line", "Block", "Call"),
    *("If", "Try", "Case", "Foreach", "Loop", "Switch"),
)
_RAW_DATA = (
    *(None, None, None, "Section", "MsgLog %ADT", "MsgSend %ADT [OB_X]", "ItemClear %ADT/PID-19"),
    # A markup-free copy INTO the input, so the #313 scan amendment's markup-free arm empties the
    # set and the raw lists reach it: one into any other handle leaves the input held.
    *("MsgTreeCopy %OUT/ to %ADT/", "If (x)", "Else", "ElseIf (y)", "Catch", 'Matching "M"'),
    *(
        "ChooseFrom (x)",
        'ActionListCall "Sub"',
        "LoopExit",
        "Try",
        "Returns",
        "ForEach %ADT/OBX $o",
    ),
)
#: Role-marked statements, so the keyword half of the rule and the handle scan are in play.
_RAW_MARKED = tuple(
    data
    for data in (
        _leaf_data(Clone(_ADT, _OUT, 1), "%ADT"),
        _leaf_data(SendS(_OUT, "OB_R"), "%ADT"),
        _leaf_data(Unread("merge", _NEW, _ADT), "%ADT"),
    )
    if data is not None
)
#: One element in ten is switched off, and one in ten carries an operator's comment.
_RAW_EXTRA = (*[""] * 8, ' Disabled="1"', ' Comment="note"')
_RAW = 4000


def _raw_element(rng: random.Random, depth: int) -> str:
    """One element of any tag, with any ``@Data``, around up to three more. No grammar: a branch
    verb on a container, a statement on a wrapper, a wrapper in a branch line. Not every spelling:
    one casing per tag, and three role-marked statements."""
    tag, data = rng.choice(_RAW_TAGS), rng.choice((*_RAW_DATA, *_RAW_MARKED))
    attr = f' Data="{_esc(data)}"' if data is not None else ""
    attr += rng.choice(_RAW_EXTRA)
    if depth == 0 or rng.random() < 0.3:
        return f"<{tag}{attr}/>"
    children = "".join(_raw_element(rng, depth - 1) for _ in range(rng.randint(0, 3)))
    if tag not in ("List", "Actions") and rng.random() < 0.6:
        children = f"<List>{children}</List>"
    return f"<{tag}{attr}>{children}</{tag}>"


def _structure_shapes() -> list[tuple[str, str]]:
    """Every shape of the battery, and ``_RAW`` lists drawn with no grammar at all. The battery's
    grammar writes well-formed constructs, so a route nobody thought to seed is not in it. The
    raw lists are for this test alone: the oracle does not model them."""
    rng = random.Random(_SEED)
    raw = ("".join(_raw_element(rng, 3) for _ in range(rng.randint(1, 4))) for _ in range(_RAW))
    return [
        *((shape.name, _render(shape.nodes, shape.inp)) for shape in _SHAPES),
        *((f"raw-{i}", xml) for i, xml in enumerate(raw)),
    ]


_STRUCTURE_SHAPES = _structure_shapes()
#: The lists drawn with no grammar, which follow the battery in ``_STRUCTURE_SHAPES``.
_RAW_LISTS = _STRUCTURE_SHAPES[len(_SHAPES) :]
#: The fewest branches main must adopt over the lists of one chunk of the shape test.
_ADOPTED_A_CHUNK = 200


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_no_branch_main_adopts_is_orphaned(chunk: int) -> None:
    """The acceptance rule of the repair to PR 1938, and more than it: the amendment changes the
    shape of no tree. See :func:`_structure_moved`."""
    moved: list[str] = []
    adopted = 0
    for name, xml in _STRUCTURE_SHAPES[chunk::_CHUNKS]:
        branches, found = _structure_moved(name, xml)
        adopted += branches
        moved.extend(found)
    assert not moved, "\n".join(moved[:20]) + f"\n... {len(moved)} in all"
    # Equal trees prove nothing where main adopts no branch, or where the import refused.
    assert adopted >= _ADOPTED_A_CHUNK


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_no_raw_list_is_quieter_than_main(chunk: int) -> None:
    """The bound of :func:`_bound`, over the lists drawn with no grammar. The battery's seeds all
    put a send main DELIVERS where a label belongs, so a refusal that went was in no shape the
    bound read (the Lander's second hold on PR 1938). The raw lists draw a role-marked send of
    ``%OUT`` onto any element, with a copy into it or without."""
    _assert_within_the_bound(_RAW_LISTS[chunk::_CHUNKS])


# The control for the bound's rule (b). The amended baseline, but with a send off a ``<Line>``
# rendered as a label and its marker, and no refusal: the rule as the Lander held it on PR 1938.
_SEND_ARM = '    if kind == "send":\n'
_QUIET_SEND = (
    '    if marker and kind == "send":\n'
    '        return [Control("block", tag, statement, body=tuple(marker)), *body]\n'
)
#: The fewest raw lists on which that control must turn the bound red.
_QUIET_RAW_FLOOR = 300
# Two more controls, each a mutant of the amended baseline: every handler takes the ``sends``
# list, as the rule the Lander held did for a send off a Line; and a ``try`` never re-raises.
_INLINE_FORM = "    inline_sends = _has_inline_send(h.steps)\n"
_GUARDED = "        if _has_refused_send(ctrl.body):\n"
_MUTANTS = {
    "every-handler-takes-the-list": (_INLINE_FORM, "    inline_sends = True\n"),
    "no-try-re-raises": (_GUARDED, "        if False:\n"),
}


def _mutant(name: str) -> Any:
    return _load_step1(
        f"_mefor_corepoint_import_step1_{name}", (*_PRE_313_AMENDMENTS, _MUTANTS[name])
    )


def _quiet_baseline() -> Any:
    amendments = (
        *(pair for pair in _PRE_313_AMENDMENTS if pair[0] != _SEND_REFUSAL),
        (_SEND_ARM, _QUIET_SEND + _SEND_ARM),
    )
    return _load_step1("_mefor_corepoint_import_step1_quiet_send", amendments)


def test_the_bound_sees_a_refusal_turned_into_a_quiet_filter() -> None:
    """The bound's rules (b) and (c) can fail. With a send off a Line rendered as a comment, the
    bound is red on every seed where main refuses that send or delivers it, and on raw lists in
    number. With the amendment as it stands, the tests above hold it green on the same lists."""
    quiet = _quiet_baseline()

    def breaches(xml: str) -> list[str]:
        return _breaches(xml, _generate(step1_unlabelled, xml), _generate(quiet, xml))

    gone = "(b) a send or a refusal of main's is gone"
    seeds = [
        s
        for s in _label_statement_shapes()
        if "-send-main-refuses" in s.name or s.name in ("2632-Block-send", "2632-Call-send")
    ]
    assert len(seeds) == 8
    for shape in seeds:
        found = breaches(_render(shape.nodes, shape.inp))
        assert any(b.startswith(gone) for b in found), shape.name
    quieter = [name for name, xml in _RAW_LISTS if any(b[:3] == "(b)" for b in breaches(xml))]
    assert len(quieter) >= _QUIET_RAW_FLOOR
    # Code review of this bound: a delivery that goes, beside a Try that gains a refusal and
    # its guard. Counted by indent alone the two cancelled, and the bound stayed green.
    later = _leaf_data(SendS(_ADT, "OB_B"), "%ADT")
    assert later is not None
    masked = (
        '<Block Data="MsgSend %ADT [OB_A]"/><Try><List><If Data="If (x)"><List>'
        + _line(later)
        + '</List></If><Line Data="Catch"/></List></Try>'
    )
    assert any(b.startswith(gone) for b in breaches(masked))
    # Each clause of the rule, on one handler. main refuses this send and names no destination.
    lone = next(s for s in _label_statement_shapes() if s.name.endswith("-naming-no-destination"))
    was = _generate(step1_unlabelled, _render(lone.nodes, lone.inp))
    assert not _quieter(was, was)
    lines = was[0].splitlines()
    assert _REFUSAL.match(lines[-2]) and lines[-1].startswith("    return None  # TODO")

    def said(src: list[str], counts: tuple[tuple[int, list[str], int], ...] = was[1]) -> str:
        return " ".join(_quieter(was, ("\n".join(src) + "\n", counts)))

    assert gone in said([*lines[:-2], lines[-1]])
    assert gone in said([*lines[:-2], "    " + lines[-2], lines[-1]])
    assert "(b) the handler ends on" in said([*lines[:-1], "    return sends"])
    assert "(c) a TODO main writes is gone" in said([*lines[:-3], *lines[-2:]])
    assert "(c) main counts ['MsgSend'] unmapped" in said(lines, ((0, [], 0),))
    # A send that goes cannot hide behind a refusal gained at the same indent elsewhere.
    elsewhere = lines[-2].replace("(no destination named)", "to OB_ELSEWHERE")
    assert gone in said([*lines[:-2], elsewhere, lines[-1]])


@pytest.mark.parametrize(
    ("mutant", "seed", "breach"),
    [
        pytest.param(
            "every-handler-takes-the-list",
            "2632-Block-flat-send-naming-no-destination",
            "(b) the handler ends on",
            id="ending",
        ),
        pytest.param(
            "no-try-re-raises",
            "2632-Block-send-in-a-try-main-delivers",
            "(b) a Catch swallows a refusal",
            id="guard",
        ),
    ],
)
def test_the_bound_sees_each_mutant_of_the_ending_and_the_guard(
    mutant: str, seed: str, breach: str
) -> None:
    """The bound's other two (b) checks can fail on generated code, not only on a hand-edited
    string. Each mutant breaks one of them, and the bound is red on the seed written for it."""
    shape = next(s for s in _label_statement_shapes() if s.name == seed)
    xml = _render(shape.nodes, shape.inp)
    assert not _breaches(xml, _generate(step1_unlabelled, xml), _generate(step1_labelled, xml))
    found = _breaches(xml, _generate(step1_unlabelled, xml), _generate(_mutant(mutant), xml))
    assert any(b.startswith(breach) for b in found), found


# --- the baseline's fail-closed amendment (BACKLOG #2526) -----------------------------------------

#: The refusal a ``try`` raises once its only ``Catch`` is switched off, after its opening quote.
_TRY_REFUSAL = r"Corepoint import: \w+: its \w+ is in a @Disabled \w+\""
#: Code lines the fail-closed amendment may write where main wrote none: the dead placeholder or
#: the handler a branch it adopts is put under, the ``pass`` an emptied block needs, the guard that
#: re-raises a refusal ahead of a Catch, and the ``return None`` of a handler left with no live
#: send. Each runs nothing, or makes the body beneath it conditional where main ran it always.
#: Also the ``sends`` list a handler takes once a send main never rendered renders dead, and
#: returns in place of main's closing ``return Send(...)``; and the refusal a ``try`` raises once
#: its only ``Catch`` is switched off, where main's ``Catch`` caught the raise.
_DEAD_LINE = re.compile(
    r"(?:(?:el)?if False:|except (?:Exception|NotImplementedError):|pass$|raise$|return None\b"
    r"|sends = \[\]$|return sends$"
    rf'|raise NotImplementedError\("{_TRY_REFUSAL}\)$)'
)


def _added_live_code(was: str, now: str) -> list[str]:
    """Every code line of ``now``'s handler that ``was`` does not hold at the same indent or
    shallower. A line one level deeper runs under a condition it did not have; a line that is not
    in ``was`` at all is new code. Neither may appear, past :data:`_DEAD_LINE`. A line under a
    dead opener (:data:`_NEVER`) never runs, so it is read in neither: a send the amendment
    renders dead where main never rendered it adds nothing, and a line main ran dead is no
    counterpart for one that runs. The one exception is a refusal a dead branch keeps (owner
    ruling 2026-11-01): it stands at the branch's level, which is shallower than main's copy when
    a ``try`` held that copy, so it is matched only to a copy ``was`` runs on the live path."""

    def indents(src: str) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        lines = _code_lines(src)
        for line, rank in zip(lines, _path_ranks(lines), strict=True):
            if rank != "dead":
                found.setdefault(line.strip(), []).append(len(line) - len(line.lstrip()))
        return {text: sorted(at) for text, at in found.items()}

    # Matched as multisets, one line of ``was`` to each line of ``now``, shallowest first: a
    # line that surfaces beside an identical one already at that indent is still new there.
    before = indents(was)
    was_lines = _code_lines(was)
    live_refusals = Counter(
        line.strip()
        for line, rank in zip(was_lines, _path_ranks(was_lines), strict=True)
        if rank == "live" and _REFUSAL.match(line)
    )
    added: list[str] = []
    for text, now_at in indents(now).items():
        if _DEAD_LINE.match(text):
            continue
        was_at = before.get(text, [])
        added.extend(
            f"{' ' * at}{text}"
            for k, at in enumerate(now_at)
            if k >= live_refusals[text] and (k >= len(was_at) or was_at[k] > at)
        )
    return added


def _code_lines(src: str) -> list[str]:
    """The handler's lines that are code: not blank, and not a comment."""
    return [line for line in _handler_lines(src)[1:] if not line.lstrip().startswith("#")]


def _holds_a_disabled_wrapper(xml: str) -> bool:
    """Whether a ``<List>``/``<Actions>`` wrapper in the list carries a ``@Disabled`` that switches
    it off. Written apart from the importer's rule: present, and not empty or a falsey word."""
    from messagefoundry._vendor.defusedxml.ElementTree import fromstring

    return any(
        elem.tag.rsplit("}", 1)[-1].lower() in ("list", "actions")
        and value.strip().lower() not in ("", "0", "false", "no")
        for elem in fromstring(_package(xml)).iter()
        for key, value in elem.attrib.items()
        if key.rsplit("}", 1)[-1].lower() == "disabled"
    )


#: The vendored tree with the scan half of the fail-closed amendment alone: it skips a disabled
#: wrapper, and the render still flattens one.
step1_scan_skips: Any = _load_step1("_mefor_corepoint_import_step1_scan_skips", (_SCAN_SKIP_PAIR,))

#: Over one chunk of the battery and the raw draw: the fewest lists whose render the amendment
#: changes past its scan, and the fewest the control reads the other way. About half the
#: smallest chunk's count, measured 2026-10-31 (101 and 30). Some chunks hold no list whose
#: scan it changes, so the scan half is held to the seeds written for a disabled wrapper.
_RENDER_FLOOR = 50
_REVERSE_FLOOR = 15
#: Of the battery's seeds that hold a disabled wrapper (307), the fewest whose scan it changes
#: (64 measured 2026-10-31).
_SCAN_FLOOR = 32


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_the_fail_closed_amendment_adds_no_live_code(chunk: int) -> None:
    """The fail-closed amendment switches live code off, against the vendored tree.

    Its scan half may change a list only where the list holds a disabled wrapper: the scan skips
    the statements it holds, as it skips a disabled statement, so a switched-off overwrite of
    the input no longer makes a later send of the input a refusal (BACKLOG #2526). Against that
    tree, the rest of it adds no code line, moves none shallower, adds no closing send, and
    refuses no list the other renders. It is quieter than main on purpose: a send main made
    from switched-off source, or from a branch it cannot place, is gone. The control: read the
    other way, the scan-only tree adds live code to the lists the render half changes, so the
    check is not blind."""
    renders = reverse = 0
    broken: list[str] = []
    for name, xml in _STRUCTURE_SHAPES[chunk::_CHUNKS]:
        was = _generate(step1_vendored_tree, xml)
        scan, now = _generate(step1_scan_skips, xml), _generate(step1_unlabelled, xml)
        if scan != was and not _holds_a_disabled_wrapper(xml):
            broken.append(f"{name}: the scan changes a list that holds no disabled wrapper")
        if now == scan:
            continue
        renders += 1
        if bool(scan[0]) != bool(now[0]):
            broken.append(f"{name}: one of the two refuses the list")
            continue
        added = _added_live_code(scan[0], now[0])
        if Counter(_trailing_sends(now[0])) - Counter(_trailing_sends(scan[0])):
            added.append("a closing return that delivers where the other's does not")
        broken.extend(f"{name}: {line}" for line in added)
        reverse += bool(_added_live_code(now[0], scan[0]))
    assert not broken, "\n".join(broken[:20]) + f"\n... {len(broken)} in all"
    assert renders >= _RENDER_FLOOR and reverse >= _REVERSE_FLOOR


def test_the_scan_half_of_the_fail_closed_amendment_changes_its_seeds() -> None:
    """The control for the scan rule above: it is not vacuous. Of the seeds that hold a disabled
    wrapper, a share render otherwise once the scan skips the wrapper."""
    seeds = [_render(s.nodes, s.inp) for s in _SHAPES if "disabled-list" in s.name]
    changed = sum(
        _generate(step1_vendored_tree, xml) != _generate(step1_scan_skips, xml) for xml in seeds
    )
    assert all(map(_holds_a_disabled_wrapper, seeds))
    assert changed >= _SCAN_FLOOR


# --- no step is more live than main under a disabled wrapper (BACKLOG #2526) ----------------------
#
# Each review round of the first cut of BACKLOG #2526 found a shape in which a step main ran
# conditionally ran on every message once a disabled wrapper was commented out. The property the
# repair holds to: every line of the head that writes a field or sends runs on a path no more
# live than the one main put it on. A line is DEAD under an ``if False:``/``elif False:``,
# ``for _item in []:`` or ``while False:``, runs in an EXCEPT when an ``except`` is the nearest
# opener that is not dead, and is LIVE otherwise. A line the head comments out never runs.
# Main is the vendored tree with the scan half of the amendment alone (``step1_scan_skips``),
# which flattens a disabled wrapper as main did.

_RANK = {"dead": 0, "except": 1, "live": 2}
_NEVER = re.compile(r"\s*(?:(?:el)?if False|for _item in \[\]|while False):")
# A write, a send, or a refused send's raise: a refusal on a more live path sends a message to
# ERROR that main delivered. The refusal a ``try`` raises once its only ``Catch`` is switched off
# is not read here: it stands where main's ``Catch`` caught the raise (:data:`_DEAD_LINE`).
_EFFECT = re.compile(
    r"(?:set_field|append_to_field|copy_field)\(|Send\("
    rf'|raise NotImplementedError\("(?!{_TRY_REFUSAL})Corepoint import: '
)
_REFUSAL_KEY = re.compile(
    r'^(raise NotImplementedError\("Corepoint import: \w+ (?:to \S+|\(no destination named\))): .*$'
)


def _liveness(src: str) -> dict[str, list[str]]:
    """Each line of the handler that writes a field or sends, and how live each copy of it runs,
    most live first. The closing ``return`` is read apart (:func:`_trailing_sends`)."""
    lines = _code_lines(src)
    found: dict[str, list[str]] = {}
    for line, rank in zip(lines, _path_ranks(lines), strict=True):
        if line.lstrip().startswith("return ") or not _EFFECT.search(line):
            continue
        # A refusal is read by the send it refuses: its reason names what the scan saw, and the
        # scan skips a disabled wrapper where main walked it.
        found.setdefault(_REFUSAL_KEY.sub(r"\1", line.strip()), []).append(rank)
    return {
        text: sorted(ranks, key=_RANK.__getitem__, reverse=True) for text, ranks in found.items()
    }


def _path_ranks(lines: list[str]) -> list[str]:
    """How live each code line runs: ``dead`` under a dead opener, ``except`` under an ``except``
    and no dead opener, else ``live``. One pass, with the enclosing lines on a stack."""
    ranks: list[str] = []
    # Each enclosing line's indent, and the rank of a line nested under it.
    stack: list[tuple[int, str]] = []
    for line in lines:
        depth = len(line) - len(line.lstrip())
        while stack and stack[-1][0] >= depth:
            stack.pop()
        rank = stack[-1][1] if stack else "live"
        ranks.append(rank)
        if rank != "dead" and _NEVER.match(line):
            below = "dead"
        elif rank == "live" and line.lstrip().startswith("except "):
            below = "except"
        else:
            below = rank
        stack.append((depth, below))
    return ranks


def _more_live_than_main(was: str, now: str) -> list[str]:
    """Every effect line of ``now`` on a path more live than ``was`` gives it: copy by copy, most
    live first. A copy ``was`` does not hold at all may only be dead.

    The closing ``return`` delivers for every message, so it may deliver to no destination
    ``was``'s own closing ``return`` does not. A send main named only under a dead arm, or in a
    branch of a branch no chain rendered, is no excuse: the head renders that branch dead too
    (the branch-of-a-branch closing return), so it never selects such a ``return``."""
    before = _liveness(was)
    worse = [
        f"the closing return delivers to {name}, where main's does not"
        for name in sorted(Counter(_trailing_sends(now)) - Counter(_trailing_sends(was)))
    ]
    for text, ranks in _liveness(now).items():
        main = before.get(text, [])
        for k, rank in enumerate(ranks):
            limit = main[k] if k < len(main) else "dead"
            if _RANK[rank] > _RANK[limit]:
                worse.append(f"{text} runs {rank} where main runs it {limit}")
    return worse


# What a disabled wrapper may hold, and what a construct's list may hold around it: every shape
# the placement tests of BACKLOG #2526 name, and the probes of its review rounds.
_OFF_HELD = (
    "",
    _line("Else"),
    _line("ElseIf (b)"),
    _line("Catch"),
    _line('Matching "M"'),
    '<List Data="MsgLog %ADT"/>',
    _line("MsgLog %ADT"),
    '<Line Data="If (a)"><List/></Line>',
    '<Line Data="If (a)"><List/></Line>' + _line("Else"),
    "<Try><List/></Try>",
    "<Try><List/></Try>" + _line("Catch"),
    '<Case Data="ChooseFrom (a)"><List/></Case>',
    '<List Disabled="1"><Line Data="If (a)"><List/></Line></List>' + _line("Else"),
    '<List Disabled="1"><Line Data="Try"><List/></Line></List>' + _line("Catch"),
    '<Try><List Disabled="1"><Line Data="Try"><List/></Line></List>' + _line("Catch") + "</Try>",
    '<List Disabled="1"/>',
    _line("Catch", _line("Else") + _line("MsgSend %ADT [OB_OFF]")),
    _line("Else", _line("ItemClear %ADT/PID-90")),
    # A refused send, of a handle not provably the input. Not one in a Block's label: main
    # delivered that one, and the label amendment refuses it, apart from this amendment.
    _line(_leaf_data(SendS(_OUT, "OB_R"), "%ADT") or ""),
)
_OFF_WRAPPINGS = (
    '<List Disabled="1">{m}</List>',
    '<Actions Disabled="1">' + _line("ItemClear %ADT/PID-91") + "{m}</Actions>",
    '<List Disabled="1"><List>{m}</List></List>',
    '<List><List Disabled="1">{m}</List></List>',
    '<List Disabled="1"><List Disabled="1">{m}</List></List>',
)
_AROUND = (
    "{x}",
    '<Line Data="ForEach %ADT/OBX $o"><List>{x}</List></Line>',
    "<Try><List>{x}</List></Try>",
    '<Line Data="Try"><List>{x}</List></Line>',
    '<Line Data="If (a)"><List>{x}</List></Line>',
    '<Case Data="ChooseFrom (a)"><List>{x}</List></Case>',
    '<Line Data="If (a)"><List/></Line><Line Data="Else"><List>{x}</List></Line>',
    '<Line Data="Try"><List/></Line><Line Data="Catch"><List>{x}</List></Line>',
)
_THEN = ("", _line("Else"), _line("ElseIf (b)"), _line("Catch"), _line('Matching "M"'))


def _off_wrapper_battery() -> list[str]:
    """Each wrapping of each held shape, then each marker main might adopt or split there, then
    a write and a send, in each construct. Plus the seeds of :func:`_switched_off_wrapper_repros`
    and one drawn list per ten of these, mixing wrappers, markers and constructs at random."""
    lists: list[str] = []
    for held in _OFF_HELD:
        for wrapping in _OFF_WRAPPINGS:
            off = wrapping.replace("{m}", held)
            for then in _THEN:
                tail = (
                    _line("ItemClear %ADT/PID-3")
                    + off
                    + then
                    + _line("ItemClear %ADT/PID-19")
                    + _line("MsgSend %ADT [OB_FLAT]")
                )
                lists.extend(around.replace("{x}", tail) for around in _AROUND)
    lists.extend(_render(s.nodes, s.inp) for s in _switched_off_wrapper_repros())
    rng = random.Random(_SEED)
    pieces = (
        *_OFF_HELD,
        *_THEN,
        _line("ItemClear %ADT/PID-19"),
        _line("MsgSend %ADT [OB_X]"),
        _line(
            "Else", _line("ItemClear %ADT/PID-92") + _line("Else") + _line("MsgSend %ADT [OB_X]")
        ),
    )

    def drawn(depth: int) -> str:
        out = ""
        for _ in range(rng.randint(1, 4)):
            pick = rng.random()
            if depth and pick < 0.35:
                out += rng.choice(_OFF_WRAPPINGS).replace("{m}", drawn(depth - 1))
            elif depth and pick < 0.55:
                out += rng.choice(_AROUND).replace("{x}", drawn(depth - 1))
            else:
                out += rng.choice(pieces)
        return out

    lists.extend(drawn(3) for _ in range(len(lists) // 10))
    return [xml for xml in lists if _holds_a_disabled_wrapper(xml)]


_OFF_WRAPPER_LISTS = _off_wrapper_battery()
#: Over one chunk of the battery: the fewest lists whose effect lines the head places otherwise
#: than main, and the fewest the control reads the other way. About half the smallest chunk's
#: count, measured 2026-11-01 over 3908 lists (43 and 5).
_PLACED_OTHERWISE_FLOOR = 20
_REVERSED_FLOOR = 2


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_no_step_is_more_live_than_main_under_a_disabled_wrapper(chunk: int) -> None:
    """The property of BACKLOG #2526: over every list of the battery, no line of the head that
    writes or sends runs on a path more live than main's. The control: read the other way, main
    is more live than the head on many of them, so the reading is not blind."""
    broken: list[str] = []
    otherwise = reverse = 0
    for xml in _OFF_WRAPPER_LISTS[chunk::_CHUNKS]:
        was, now = _generate(step1_scan_skips, xml)[0], _generate(head, xml)[0]
        if bool(was) != bool(now):
            broken.append(f"{xml}: one of the two refuses the list")
            continue
        worse = _more_live_than_main(was, now)
        broken.extend(f"{xml}: {line}" for line in worse)
        otherwise += _liveness(was) != _liveness(now)
        reverse += bool(_more_live_than_main(now, was))
    assert not broken, "\n".join(broken[:10]) + f"\n... {len(broken)} in all"
    assert otherwise >= _PLACED_OTHERWISE_FLOOR and reverse >= _REVERSED_FLOOR


def test_the_liveness_reading_tells_the_three_paths_apart() -> None:
    """The control for the reading itself, on main's own render: a send under a dead arm, in an
    ``except`` and at the handler's own level."""
    send = _line("MsgSend %ADT [OB_X]")
    for xml, rank in (
        (f'<Line Data="If (a)"><List>{send}</List></Line>', "dead"),
        (f"<Try><List/></Try>{_line('Catch', send)}", "except"),
        (send, "live"),
        (f'<Line Data="ForEach %ADT/OBX $o"><List>{send}</List></Line>', "dead"),
    ):
        ranks = _liveness(_generate(step1_scan_skips, xml)[0])
        assert ranks['sends.append(Send("OB_X", msg.copy()))  # Corepoint MsgSend'] == [rank], xml


def test_the_structure_check_sees_an_orphan_and_an_adoption() -> None:
    """The control for the test above: the reading tells an adopted branch from an orphaned one, on
    the vendored tree itself. A ``<List>`` holding a statement between an If and its Else orphans
    the Else on main; an empty one does not."""
    if_x, arm = _SIBLING_PAIRS[0][1], _line("Else", _line("MsgLog %ADT"))
    adopted = _skeleton(step1_vendored_tree, if_x + "<List/>" + arm)
    orphaned = _skeleton(step1_vendored_tree, if_x + "<List>" + _FILLED + "</List>" + arm)
    assert adopted == ((("if", (), (("else", (".",), ()),)),),)
    assert orphaned == ((("if", (), ()), ".", ("else", (".",), ())),)
    # The raw lists reach what the seeds are written for: branches main adopts, in number, in
    # lists where the amendment marks a statement.
    raw = [xml for _, xml in _RAW_LISTS]
    marked = [xml for xml in raw if step1._LABEL_STATEMENT_WHY in _generate(step1, xml)[0]]
    assert len(raw) == _RAW and len(marked) >= _RAW // 2
    assert sum(_adopted(h) for xml in marked for h in _skeleton(step1_unlabelled, xml) or ()) >= 500
    # And every seed with a wrapper between a construct and a sibling branch main adopts is one
    # the bound sees change.
    nested = [s for s in _label_statement_shapes() if "-before-a-sibling-" in s.name]
    held = [
        s
        for s in nested
        if any(_adopted(h) for h in _skeleton(step1_unlabelled, _render(s.nodes, s.inp)) or ())
    ]
    filled = sum(name.startswith("filled") for name in _NESTED_WRAPPERS)
    assert len(nested) == len(_SIBLING_PAIRS) * 2 * (1 + len(_NESTED_WRAPPERS))
    assert len(held) == len(nested) - len(_SIBLING_PAIRS) * 2 * filled > 0
    assert all(_amendment_changes(s) for s in held)


@pytest.mark.parametrize("chunk", range(_CHUNKS))
def test_the_head_never_fails_open_where_step1_did_not(chunk: int) -> None:
    failures: list[str] = []
    for shape in _SHAPES[chunk::_CHUNKS]:
        found = _violations(shape)
        if found:
            failures.append(f"{shape.name}: {found[0]}  ({len(found)} total)")
    assert not failures, "\n".join(failures[:40]) + f"\n... {len(failures)} shapes fail open"


@pytest.mark.parametrize(
    "shape",
    [s for s in _seed_shapes() if s.name.startswith("d26545d6f-high")],
    ids=lambda s: s.name,
)
def test_the_d26545d6f_high_repros_do_not_fail_open(shape: Shape) -> None:
    """Named separately so the Lander's HIGH on PR 1900 stays visible in a test id."""
    assert _violations(shape) == []


# --- a dead branch keeps a refusal main raised (owner ruling 2026-11-01) ---------------------------

#: Over the drawn lists below: the fewest whose handler main sends to ERROR and whose head keeps a
#: refusal for a dead branch, the fewest that keep one and deliver with it taken out, and the
#: fewest where main does not raise and the head holds a dead branch. About half of what was
#: measured 2026-11-01 over 1500 lists (900, 678 and 321).
_KEPT_FLOOR = 450
_FAILS_OPEN_FLOOR = 340
_DEAD_NO_RAISE_FLOOR = 160
_KEPT_UNDER_WRAPPERS_FLOOR = 100
_KEPT_COMMENT = re.compile(
    r"^\s*# TODO: Corepoint \S+ never runs, but its .*\n\s*raise Not.*\n", re.M
)


def _dead_branch_lists(switched_off: bool = False) -> list[str]:
    """Lists of orphans, branches adopted across a step, and what may hold them, with no raising
    write in them: a raise here is a refusal, on every message. ``switched_off`` draws disabled
    wrappers among them too."""
    rng = random.Random(_SEED)
    send, write = _line("MsgSend %ADT [OB_X]"), _line("ItemClear %ADT/PID-19")
    refused = _line(_leaf_data(SendS(_OUT, "OB_R"), "%ADT") or "")
    between = ('<Line Data="MsgLog %ADT"/>', "<Line/>", write, "")

    def drawn(depth: int) -> str:
        out = ""
        for _ in range(rng.randint(1, 4)):
            pick = rng.random() if depth else 1.0
            inner = drawn(depth - 1) if depth else ""
            if switched_off and depth and rng.random() < 0.25:
                out += f'<List Disabled="1">{inner}</List>'
            elif switched_off and not depth and rng.random() < 0.25:
                out += '<List Disabled="1">' + _line(rng.choice(("Else", "Catch"))) + "</List>"
            elif pick < 0.3:
                out += _line(rng.choice(("Else", "ElseIf (y)", "Catch", 'Matching "M"')), inner)
            elif pick < 0.45:
                arm = _line(rng.choice(("Else", "ElseIf (y)")), drawn(depth - 1))
                out += f'<Line Data="If (x)"><List>{inner}</List></Line>'
                out += rng.choice(between) + arm
            elif pick < 0.55:
                out += f'<Block Data="Section"><List>{inner}</List></Block>'
            elif pick < 0.7:
                out += f"<Try><List>{inner}</List></Try>"
            elif pick < 0.78:
                arm = _line('Matching "M"', drawn(depth - 1))
                out += f'<Case Data="ChooseFrom (a)"><List>{inner}</List></Case>'
                out += rng.choice(between) + arm
            elif pick < 0.85:
                out += f'<Line Data="ForEach %ADT/OBX $o"><List>{inner}</List></Line>'
            else:
                out += rng.choice((send, write, send, write, send, write, send, refused))
        return out

    return [drawn(2) for _ in range(1500)]


def _raises(src: str, where: Path) -> bool:
    """Whether the handler ``src`` holds raises on :data:`_INPUT`: the message goes to ERROR."""
    registry = Registry()
    namespace: dict[str, Any] = {"__name__": "mefor_differential_generated"}
    with _loading(read_config_snapshot(where, strict=False), registry):
        exec(compile(src, _GENERATED, "exec"), namespace)
    try:
        registry.handlers["t"](Message.parse(_INPUT))
    except NotImplementedError:
        return True
    return False


def test_the_head_goes_to_error_on_exactly_the_lists_the_baseline_does(tmp_path: Path) -> None:
    """The owner's ruling of 2026-11-01, by execution, against the vendored tree with the scan half
    alone, whose render inlines an orphan as the vendored tree's does. With no write that can raise in play, it
    raises on a list exactly where the head does, over a battery that orphans and adopts across
    a step at every depth: never a delivery where it refused, nor an ERROR it did not make. The
    battery holds no wrapper (the next test), call, unmodelled element or stray; the unit tests
    name those. The control: with the kept refusals taken out of the head's module, it delivers on
    the lists they are kept for, which is the fail-open this repairs, so the check is not blind."""
    differ: list[str] = []
    kept = dead_no_raise = fails_open = 0
    for xml in _dead_branch_lists():
        was, now = _generate(step1_scan_skips, xml)[0], _generate(head, xml)[0]
        if not was or not now:
            continue
        main_raises = _raises(was, tmp_path)
        if main_raises != _raises(now, tmp_path):
            differ.append(f"main raises: {main_raises}: {xml}")
        if _KEPT_COMMENT.search(now):
            kept += main_raises
            without = _KEPT_COMMENT.sub("", now)
            fails_open += main_raises and not _raises(without, tmp_path)
        elif "this branch never runs" in now and not main_raises:
            dead_no_raise += 1
    assert not differ, "\n".join(differ[:5]) + f"\n... {len(differ)} in all"
    assert kept >= _KEPT_FLOOR and dead_no_raise >= _DEAD_NO_RAISE_FLOOR
    assert fails_open >= _FAILS_OPEN_FLOOR


def test_the_head_makes_no_error_the_baseline_does_not_under_a_disabled_wrapper(
    tmp_path: Path,
) -> None:
    """The other half under a disabled wrapper, where only this half holds: a refused send
    switched off no longer raises, as ADR 0086 (c.2) says, but no kept refusal may raise on a list
    the baseline delivers. A branch closed by a wrapper was a dead arm on main, and so was a
    branch of it. The control: the battery does keep refusals."""
    extra: list[str] = []
    kept = 0
    for xml in _dead_branch_lists(switched_off=True):
        was, now = _generate(step1_scan_skips, xml)[0], _generate(head, xml)[0]
        if not was or not now:
            continue
        kept += bool(_KEPT_COMMENT.search(now))
        if _raises(now, tmp_path) and not _raises(was, tmp_path):
            extra.append(xml)
    assert not extra, "\n".join(extra[:5]) + f"\n... {len(extra)} in all"
    assert kept >= _KEPT_UNDER_WRAPPERS_FLOOR
