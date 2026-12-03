# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Deterministic Corepoint action-list import → code-first ``@router``/``@handler`` modules (ADR 0086).

The **inverse** of the ADR 0076 §2 vocabulary table: where the lens *reads* a vocabulary-authored
Handler back into a typed action-list, this importer *writes* a Corepoint-style action-list forward
into a real ``.py`` config module that calls the same :mod:`messagefoundry.actions` vocabulary and
returns :class:`~messagefoundry.Send` against the :class:`~messagefoundry.parsing.message.Message`
API. The emitted ``.py`` is the **only** artifact and execution path — there is no interpreter and no
declarative model (CLAUDE.md §12 / ADR 0076).

**The input schema is VALIDATED** (BACKLOG #105; ADR 0086 §2's "synthetic-until-validated" caveat is
discharged by the 2026-07-24 amendment). A real Corepoint export is **XML, not JSON**:

* Root ``<Package>``; the transform logic lives in ``<Package>/<ActionList Name= Desc=>/<List>``.
* Inside a ``<List>`` the statement elements are ``<Block>``, ``<Line>``, ``<Call>``, ``<Case>``,
  ``<Foreach>``, ``<If>``, ``<Loop>``, ``<Try>``. ``<Block>``/``<Call>`` (and the control elements)
  carry a nested ``<List>``/``<Actions>``, so an action-list is a **recursive control-flow tree**, not
  a flat sequence.
* Attributes are ``@Data`` (the statement), optional ``@Disabled``, optional ``@Comment``; ``<If>`` and
  ``<Try>`` may carry **no** ``@Data`` (pure containers).
* **``@Data`` is wrapped in rich-text markup** (syntax-colouring tags + HTML entities) — it MUST be
  run through :func:`strip_markup` to recover the plain ``Verb operand operand …`` statement. This was
  the single biggest schema surprise: without the strip, the overwhelming majority of statements fail
  to classify because the leading token is markup, not a verb. The strip recovers the text only; it
  maps nothing on its own. A write or a send is read from the role spans (:func:`parse_roles`);
  which other ``@Data`` takes the flat reading is :func:`_unread_markup`'s call, and ADR 0086
  §2(b″) states the rule (BACKLOG #5556).
* **``<Block>`` is a comment / section label, not an action** — it is preserved as a comment in the
  generated module and never emitted as a step. A statement written in the ``@Data`` of any
  element but a ``<Line>`` is marked as a counted TODO and never emitted as a write or a
  delivery; a ``MsgSend`` in a Block's or a Call's ``@Data`` is a refused send, which
  raises (BACKLOG #2632; see
  :func:`_label_statement`).
* Operands are ``$variable``, ``%tree/path`` (a message-tree path), ``"string literal"``,
  ``[bracketed option]`` and ``(parenthesised condition)``; the verb vocabulary is **42 verbs**, of
  which 30 cover 99.4% of statements.
* Other ``<Package>``-level subtrees (``<Connection>``/``<Table>``/``<Row>``/``<Cell>``, ``<Codeset>``,
  ``<Association>``, ``<Namespace>``, ``<FtpEndpoint>``, ``<SOAPWSEndpoint>``, ``<DataPoint>``,
  ``<OtherObjects>``) are **not** modelled — the parser never walks them, so they are neither imported
  nor a crash. Endpoint wiring therefore comes out as an inert, `deployed=False` placeholder to
  hand-finish. This tolerance is **package-level only**: an element inside an action-list is a
  *statement position*, so an unmodelled tag there is reported and counted, never skipped.

:func:`parse_package` is the primary, validated path; :func:`parse_any` sniffs (a leading ``<`` ⇒ XML)
and :func:`parse_export` remains for the **superseded synthetic JSON model** ADR 0086 §2(a) defined
before the real shape was known.

**Every source element inside an action-list is accounted for (count-and-log ethos).** A verb that
maps to a v1 vocabulary helper emits that call; an **unmapped** verb — and an element whose **tag** this
layer does not model — is *never silently dropped*: it emits an in-place ``# TODO: Corepoint …
hand-finish`` marker naming the intended target field when one is recoverable, its subtree is parsed
and inlined beneath it, and the import summary counts it. An unmapped verb emits **no live code at
all** — see :func:`_decline` for why the former ``msg.set`` "passthrough stub" was not inert.
Control flow is emitted as real nested Python (``if``/``for``/``while``/``try``) whose *condition* is
left as an explicit, dead (`False`) hand-finish placeholder — a Corepoint condition expression is not
Python and is never guessed. ``@Disabled`` is honoured at **every** level — a single statement, a
``<Block>``, a ``<List>``/``<Actions>`` wrapper, a whole ``<ActionList>``, the ``<Package>`` — and always renders as commented-out
pseudo-source: never live code, and a disabled action-list is not routed to.

**Security (untrusted input).** A Corepoint export is untrusted *data*, never instructions
(CLAUDE.md §5/§8). Every value lifted from the export into generated Python source is rendered through
:func:`_lit` (:func:`json.dumps`), which emits a fully-escaped string/list/dict **literal** — a stray
quote, newline, or backslash cannot break out of the literal into executable code, so a hostile export
cannot inject code into the generated module. A value JSON *can* render but Python cannot read back —
``null``/``true``/``false``/a non-finite number, or a string carrying an unpaired surrogate — is
refused as a :class:`CorepointImportError` rather than written into a module that fails at import or at
encode. Text that rides into a *comment* is flattened by :func:`_comment_text` (whitespace collapsed,
non-whitespace controls deleted), so a crafted ``@Data``/``@Comment``, action class name, or recovered
target field cannot escape the ``#`` into a statement, and a NUL cannot make the module uncompilable.
XML is parsed through **defusedxml** with ``forbid_dtd``/``forbid_entities``/``forbid_external`` all
on, so a billion-laughs or external-entity payload raises instead of expanding.
Paths ride across as data to :meth:`Message.set` at run time. The JSON model's endpoint config (a
File ``directory``, an MLLP port or host) is the export's own text, so :func:`generate_module` keeps
it as written and emits every endpoint ``deployed=False`` for an operator to review, as the XML layer
does (BACKLOG #1130).

**Message handles become Python locals, in a FULLY UNDERSTOOD list only (BACKLOG #313 step 2, ADR
0086).** An action-list works on several message trees at once; a Handler receives one ``msg``. Before
a list is parsed, :func:`_understood_list` decides once whether every element in it, at every depth,
is on a small allow-list: a plain clone, a buildable ``MsgCreate``, a field write, a ``MsgLog``, a
``MsgSend``, a ``<Block>`` with no label, and a surely disabled step, each spelled in
exactly one canonical shape. Only then does :class:`_Binder` give each handle its own local, in
statement order. Every other list takes the step 1 path unchanged, byte for byte.

Pure (parse + string codegen): no network, no message content, no dependency beyond the engine's
vendored ``defusedxml`` copy (``messagefoundry/_vendor/defusedxml/``) and its own HL7 model
(:mod:`messagefoundry.parsing.message`, which builds a ``MsgCreate`` skeleton) — safe to run anywhere.
"""

from __future__ import annotations

import html
import json
import keyword
import logging
import os
import re
import unicodedata
from dataclasses import dataclass, field, replace
from itertools import groupby
from math import isfinite
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeGuard
from xml.etree.ElementTree import (  # nosec B405 — exception type only; every parse goes through defusedxml
    ParseError,
)

import messagefoundry
import messagefoundry.actions as _actions
from messagefoundry._vendor.defusedxml.common import DefusedXmlException
from messagefoundry._vendor.defusedxml.ElementTree import fromstring as _xml_fromstring
from messagefoundry.connection_names import CONNECTION_NAME_MAX_LENGTH, is_connection_name
from messagefoundry.controlchars import strip_control_chars
from messagefoundry.parsing import _builtin_hl7
from messagefoundry.parsing.message import Message
from messagefoundry.parsing.peek import parse_path
from messagefoundry.redaction import codec_safe_str, safe_exc

if TYPE_CHECKING:  # runtime never needs the class — only the annotations do
    from collections.abc import Callable, Iterable, Iterator
    from xml.etree.ElementTree import (  # nosec B405 — type-only import (see above)
        Element,
    )

__all__ = [
    "CorepointImportError",
    "Action",
    "UnmappedAction",
    "LabelMarker",
    "Control",
    "Handler",
    "Destination",
    "Channel",
    "ChannelResult",
    "ImportResult",
    "RoleToken",
    "Operand",
    "strip_markup",
    "parse_roles",
    "tokenize_statement",
    "parse_package",
    "parse_any",
    "parse_export",
    "generate_module",
    "import_corepoint",
]


class CorepointImportError(ValueError):
    """The import could not be completed: the export is malformed, or the module it generates is not
    valid Python.

    A subclass of :class:`ValueError`; the CLI turns it into a clean error + non-zero exit. The
    importer treats the export as untrusted data, so a structural problem — including a rejected DTD
    or entity payload — is reported, never raised as an uncaught traceback.

    Most arms blame the EXPORT (malformed XML/JSON, a missing field). One does not: a
    :class:`SyntaxError` caught by :func:`_verify_compilable` is a defect in this generator, so an
    operator reading the message should not assume their export is at fault."""


# --- intermediate action model ----------------------------------------------


@dataclass(frozen=True, eq=False)
class _SwitchedOff:
    """The ``@Disabled`` ``<List>``/``<Actions>`` wrapper a step was written in (BACKLOG #2526).

    The parse flattens such a wrapper exactly as it flattens a live one, so every test of where a
    step lands sees what it would see with the wrapper live, but for one: :func:`_runs_nothing`
    reads the mark, so a sibling branch carrying its own body may be adopted across a marked step
    where main orphaned it. Each step it held carries this mark,
    at any depth, and :func:`_switch_off` then renders it commented out. ``source`` is the
    wrapper's tag and ``label`` its ``@Data`` or ``@Comment``, for the comment's header. Each
    wrapper is its own mark, compared by identity, so two wrappers that read alike are still two
    disabled steps."""

    source: str
    label: str


@dataclass(frozen=True)
class Action:
    """A mapped transform step — a v1 vocabulary call ready to emit.

    ``args`` are already-rendered Python source fragments for the positional arguments *after* the
    leading message argument; ``keywords`` are ``(name, rendered_value)`` pairs. ``source_class`` is
    the originating Corepoint action class (kept for provenance in comments/summaries).

    ``target`` is the Python local the call writes: ``msg``, or in a fully understood list the local
    :class:`_Binder` gave another handle (BACKLOG #313 step 2). Always a name this module generated."""

    source_class: str
    vocabulary: str
    args: tuple[str, ...]
    keywords: tuple[tuple[str, str], ...] = ()
    target: str = "msg"
    # The ``@Disabled`` wrapper this step was written in, if any (:class:`_SwitchedOff`).
    off: _SwitchedOff | None = None


@dataclass(frozen=True)
class UnmappedAction:
    """A source action with no v1 vocabulary mapping — emitted as a visible TODO marker, never code.

    ``detail`` is a short human note for the marker, and it is where the recovered target field rides
    when the export names one: there is deliberately NO field to carry a stub target, because there is
    no stub. See :func:`_decline` for why a "best-effort passthrough" line is not inert."""

    source_class: str
    detail: str
    # The ``@Disabled`` wrapper this step was written in, if any (:class:`_SwitchedOff`).
    off: _SwitchedOff | None = None


@dataclass(frozen=True)
class LabelMarker(UnmappedAction):
    """The counted TODO for a statement written in the ``@Data`` of an element that is not a
    ``<Line>`` (:func:`_label_marker`, BACKLOG #2632).

    It renders and counts as any :class:`UnmappedAction`. It is its own type because it is no
    statement position of the export: every test that decides the SHAPE of the tree leaves it
    out, so the tree is the one the same export gives with no marker in it. At least these three
    decide shape: :func:`_parse_list` (which construct a sibling branch continues),
    :func:`_split_branches` (which marker opens a branch) and the branch-group test in
    :func:`_parse_statement`."""


@dataclass(frozen=True)
class _NoStatement(UnmappedAction):
    """The counted TODO for a ``<Line>`` holding no statement: an empty line, or one carrying only
    an operator's ``@Comment``.

    It renders and counts as any :class:`UnmappedAction`. It is its own type so
    :func:`_runs_nothing` can tell it from a statement the import could not map (BACKLOG #2685)."""


@dataclass(frozen=True)
class Control:
    """A non-leaf element of the ``<Package>`` control-flow tree — a construct with a nested body.

    ``kind`` is the *emitted* shape, deliberately named after the Python it becomes so the generator
    stays a dumb renderer:

    ``"block"``   a ``<Block>`` section label / ``<Call>`` inline — a **comment** plus its body at the
                  *same* indentation (a ``<Block>`` is a label, never an action, so it emits no step).
    ``"call"``    an ``ActionListCall`` whose target list is inlined — rendered like ``"block"``.
    ``"if"``      with ``branches`` of kind ``"elif"``/``"else"``.
    ``"for"``     ``ForEach`` · ``"while"`` ``Loop`` · ``"break"`` ``LoopExit``.
    ``"try"``     with ``branches`` of kind ``"except"`` (``Catch``).
    ``"case"``    ``ChooseFrom``/``<Case>`` with ``branches`` of kind ``"match"`` (``Matching``).
    ``"send"``    a ``MsgSend`` — ``args`` carries the rendered destination-name literal (empty when
                  the export names none, which degrades to a TODO marker rather than a guess).
                  ``refusal`` is non-empty when the statement delivers a handle that is not provably
                  ``msg``; the render then raises at the send site instead of sending (BACKLOG #313).
                  ``message`` is the local a step 2 send delivers; ``""`` is a step 1 send, which
                  renders ``msg.copy()`` (BACKLOG #5823).
    ``"clone"``   a whole-tree ``MsgTreeCopy`` that binds a handle to a local, and ``"create"`` a
                  ``MsgCreate`` that does: ``args`` is ``(local, expression)``. Only :class:`_Binder`
                  makes either, in a fully understood list (BACKLOG #313 step 2).
    ``"exit"``    ``Returns``/``ActionListExit``/``ActionListStop`` — no faithful vocabulary form, so a
                  TODO marker (never a silent flatten).
    ``"unknown"`` an element in a statement position whose TAG this layer does not model (a ``<Switch>``,
                  a ``<Lines>`` typo, a future construct) — a TODO marker whose body is inlined and
                  counted, because dropping the subtree is exactly the accept-and-drop this importer
                  refuses. The marker says the scope was lost, so a human re-scopes it.
    ``"disabled"`` an element carrying ``@Disabled`` — the whole subtree is preserved as commented-out
                  pseudo-source and is **never** emitted as live code. Also carries a whole
                  ``<ActionList>``/``<Package>`` switched off at the top (see :func:`_disabled_scope`).

    ``detail`` is the markup-stripped statement (the condition/operands) and rides only into comments.
    A Corepoint condition is not a Python expression, so a control's *condition* is emitted as an
    explicit dead placeholder (``if False:``/``for _item in []:``) beside a TODO — never guessed."""

    kind: str
    source_verb: str
    detail: str = ""
    args: tuple[str, ...] = ()
    body: tuple[Step, ...] = field(default_factory=tuple)
    branches: tuple[Control, ...] = field(default_factory=tuple)
    # RAW text (escaped at the render site, like ``detail``). Only ``"send"`` sets it.
    refusal: str = ""
    # The local a live step 2 ``"send"`` delivers: a name this module generated, never export text.
    # ``""`` is a step 1 send; the render says what it delivers.
    message: str = ""
    # ``"call"`` on a ``"block"`` that would have been one, had its ``@Data`` not been a statement
    # off a ``<Line>`` (BACKLOG #2632). It renders and counts as the label it is. Only the test
    # that decides the shape of the tree reads it (:func:`_structural_kind`).
    demoted_from: str = ""
    # On a ``"disabled"`` statement, the kind it would have rendered as live, ``""`` for a
    # transform statement. Only :func:`_holds_a_chain` reads it (BACKLOG #2685).
    disabled_kind: str = ""
    # The ``@Disabled`` wrapper this step was written in, if any (:class:`_SwitchedOff`).
    off: _SwitchedOff | None = None
    # A branch lifted out of the loop it was written in (:func:`_switch_off_control`). A
    # ``LoopExit`` in it named that loop, so it is no ``break`` of a loop around it, as
    # :func:`_stray_branches` drops the loop for a stray. The render and the count both read it.
    out_of_loop: bool = False
    # On a ``"try"`` left with no ``Catch`` because one was switched off (:func:`_switch_off_control`),
    # why. Main's ``Catch`` caught every raise in the body, so an enclosing ``Catch`` never ran on
    # that path. The render raises a refusal there, which every enclosing ``try`` re-raises past its
    # handlers (:func:`_raises_a_refusal`), rather than a plain ``raise`` one of them would catch.
    catch_off: str = ""
    # A sibling branch adopted across a step that runs nothing but is no label marker
    # (:func:`_adopt_branch`). Main orphaned it and counted it unmapped, so the count still does:
    # whether Corepoint continues the construct across that step is not known (BACKLOG #2685).
    adopted_across: bool = False
    # A branch whose body main never ran, set by :func:`_switch_off_control`: a dead arm there, or a
    # branch of a branch no render emitted. It is dead here as it was there, so no refusal stands
    # in for a raise in it (:func:`_kept_refusal`). :func:`_lift_control` keeps it on what it lifts.
    never_ran: bool = False


# One node of a handler body: a mapped vocabulary call, an unmapped TODO, or a control construct.
Step = Action | UnmappedAction | Control


@dataclass(frozen=True)
class Handler:
    """One Corepoint handler: an ordered tree of mapped/unmapped/control steps + its destinations.

    ``disabled`` marks a handler whose whole ``<ActionList>`` (or the ``<Package>`` around it) carried
    ``@Disabled``: its body is emitted as commented-out pseudo-source and the router does **not**
    forward to it, so an action-list switched off in Corepoint can never come back on through the
    import."""

    name: str
    steps: tuple[Step, ...]
    destinations: tuple[str, ...]
    disabled: bool = False


@dataclass(frozen=True)
class Destination:
    """An outbound endpoint: its connection name + the rendered connector-factory call source."""

    name: str
    connector: str  # "MLLP" | "File" — drives the import list
    call: str  # e.g. 'MLLP(host="10.0.0.9", port=6000)'


@dataclass(frozen=True)
class Channel:
    """A parsed Corepoint channel: one inbound, a router over N handlers, and the outbounds they use."""

    module_name: str  # file stem + inbound connection name, e.g. IB_DEMO_ADT
    inbound_connector: str  # "MLLP" | "File"
    inbound_call: str  # e.g. "MLLP(port=2600)"
    router_name: str
    destinations: tuple[Destination, ...]
    handlers: tuple[Handler, ...]
    # Which input layer produced this channel: "xml" (the validated ``<Package>`` export) or "json"
    # (the superseded synthetic model). Drives the generated module's provenance header and review
    # note. Both emit their endpoints ``deployed=False``: the XML export carries no modelled connection
    # subtree, and the JSON one's endpoint config is untrusted export text (see :func:`generate_module`).
    source_format: str = "json"


# --- result model ------------------------------------------------------------


@dataclass(frozen=True)
class ChannelResult:
    """The codegen outcome for one channel: the module source + mapped/unmapped counts (count-and-log)."""

    module_name: str
    filename: str
    source: str
    mapped: int
    unmapped: int
    unmapped_classes: tuple[str, ...]
    # Set when this channel's module_name collided with an earlier one and was deterministically
    # suffixed (``IB_DUP`` → ``IB_DUP_2``); the original stem so the rename is surfaced, never silent.
    renamed_from: str | None = None
    # How many ``@Disabled`` elements were preserved as commented-out pseudo-source rather than emitted
    # as live code. Counted separately from mapped/unmapped so the summary never claims a disabled
    # element shipped, and never claims it vanished either (count-and-log).
    disabled: int = 0


@dataclass(frozen=True)
class ImportResult:
    """The whole-import summary across channels — the count-and-log record the CLI prints/emits."""

    channels: tuple[ChannelResult, ...]

    @property
    def total_mapped(self) -> int:
        return sum(c.mapped for c in self.channels)

    @property
    def total_unmapped(self) -> int:
        return sum(c.unmapped for c in self.channels)

    @property
    def total_disabled(self) -> int:
        return sum(c.disabled for c in self.channels)

    def to_json(self) -> dict[str, Any]:
        return {
            "channels": [
                {
                    "module": c.module_name,
                    "filename": c.filename,
                    "mapped": c.mapped,
                    "unmapped": c.unmapped,
                    "unmapped_classes": list(c.unmapped_classes),
                    "renamed_from": c.renamed_from,
                    "disabled": c.disabled,
                }
                for c in self.channels
            ],
            "total_mapped": self.total_mapped,
            "total_unmapped": self.total_unmapped,
            "total_disabled": self.total_disabled,
        }


# --- the mapping table (INVERSE of ADR 0076 §2) ------------------------------
#
# Each entry maps a Corepoint action class to a v1 vocabulary helper and the export keys that supply
# its positional/keyword arguments. Widening this roster is an ordinary addition (ADR 0086 §2 mirrors
# ADR 0076's "widening the roster is ordinary; widening the grammar needs an amendment").


def _map_action(raw: dict[str, Any]) -> Action | UnmappedAction:
    """Map one export action object to a mapped :class:`Action` or an :class:`UnmappedAction`.

    Reads the action ``class`` (the Corepoint action-class name) and dispatches on it. A recognized
    class with a missing required field is reported as :class:`CorepointImportError` (a malformed
    export), *not* silently coerced — an unrecognized class degrades to :class:`UnmappedAction`."""
    cls = _req_str(raw, "class", "action")

    if cls == "ItemCopy":
        return Action(
            cls,
            "copy_field",
            (_lit(_req_str(raw, "source", cls)), _lit(_req_str(raw, "destination", cls))),
        )
    if cls == "ItemReplace":
        return Action(
            cls,
            "set_field",
            (_lit(_req_str(raw, "target", cls)), _lit(_req_str(raw, "value", cls))),
        )
    if cls == "ItemAppend":
        return Action(
            cls,
            "append_to_field",
            (_lit(_req_str(raw, "target", cls)), _lit(_req_str(raw, "suffix", cls))),
        )
    if cls in ("ItemFormatDate", "ItemTransformDate"):
        kws: list[tuple[str, str]] = []
        in_fmt = raw.get("inputFormat")
        if isinstance(in_fmt, str):
            kws.append(("in_fmt", _lit(in_fmt)))
        return Action(
            cls,
            "format_date",
            (_lit(_req_str(raw, "target", cls)), _lit(_req_str(raw, "outputFormat", cls))),
            tuple(kws),
        )
    if cls in ("ItemConvert", "ItemFormat"):
        return Action(
            cls,
            "convert_case",
            (_lit(_req_str(raw, "target", cls)), _lit(_req_str(raw, "mode", cls))),
        )
    if cls == "ItemCodeLookup":
        table = raw.get("table")
        if not isinstance(table, dict):
            raise CorepointImportError(
                f"ItemCodeLookup action requires an object 'table', got {type(table).__name__}"
            )
        kws2: list[tuple[str, str]] = []
        if "default" in raw:
            kws2.append(("default", _lit(raw["default"])))
        return Action(
            cls, "code_lookup", (_lit(_req_str(raw, "target", cls)), _lit(table)), tuple(kws2)
        )
    if cls == "ItemSplit":
        dests = raw.get("destinations")
        if not isinstance(dests, list) or not all(isinstance(d, str) for d in dests):
            raise CorepointImportError(
                "ItemSplit action requires a 'destinations' array of field paths"
            )
        return Action(
            cls,
            "split_field",
            (
                _lit(_req_str(raw, "source", cls)),
                _lit(_req_str(raw, "separator", cls)),
                _lit(dests),
            ),
        )
    if cls in ("SegmentCopy", "ItemSegmentCopy"):
        kws3: list[tuple[str, str]] = []
        occ = raw.get("occurrence")
        if isinstance(occ, int) and not isinstance(occ, bool):
            kws3.append(("occurrence", str(occ)))
        return Action(cls, "copy_segment", (_lit(_req_str(raw, "segment", cls)),), tuple(kws3))
    if cls in ("SegmentDelete", "ItemSegmentDelete"):
        return Action(cls, "delete_segment", (_lit(_req_str(raw, "segment", cls)),))

    # Unrecognized: never dropped. The recovered target rides into the marker TEXT, not into a live
    # ``msg.set`` line — see :func:`_decline` for why that stub was never the inert marker it claimed.
    # Both ``cls`` and the target stay RAW here, and that is deliberate: unlike every other value this
    # layer handles neither has been through a grammar, so both need escaping — but a comment needs a
    # different escape from a literal, and the renderer is the one place that knows a value is about
    # to become a comment. :func:`_generate_steps` applies :func:`_comment_text`; escaping here too
    # would leave a reader unable to tell which of the two is the contract.
    recovered = raw.get("target") or raw.get("destination") or raw.get("source")
    detail = f"no v1 vocabulary mapping for Corepoint {cls}"
    if isinstance(recovered, str) and recovered:
        detail += f"; intended target {recovered}"
    return UnmappedAction(cls, detail)


# --- export parsing (defensive; untrusted data) ------------------------------


def parse_export(text: str) -> tuple[Channel, ...]:
    """Parse the **superseded synthetic JSON** export model (ADR 0086 §2(a)) into the channel model.

    Kept working for the fixtures/tooling written against it before the real shape was known; the
    validated path is :func:`parse_package` (XML). :func:`parse_any` dispatches between them.

    Defensive throughout: a JSON syntax error or a structural violation raises
    :class:`CorepointImportError` (never an uncaught traceback), because the export is untrusted data.
    Returns one :class:`Channel` per exported channel."""
    # json's depth-limit RecursionError is a refusal too, not a raw traceback. Neither refusal chains
    # the decode error, which holds the whole export and its credentials (BACKLOG #2085); json's own
    # text is a fixed reason and a position, so it stays in the message.
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        refused: str | None = f"export is not valid JSON: {exc}"
    except RecursionError:
        refused = "export is nested too deeply to parse"
    else:
        refused = None
    if refused is not None:
        raise CorepointImportError(refused)
    if not isinstance(doc, dict):
        raise CorepointImportError("export root must be a JSON object")
    channels_raw = doc.get("channels")
    if not isinstance(channels_raw, list) or not channels_raw:
        raise CorepointImportError("export must carry a non-empty 'channels' array")

    channels: list[Channel] = []
    for i, ch in enumerate(channels_raw):
        if not isinstance(ch, dict):
            raise CorepointImportError(f"channel #{i} must be an object")
        channels.append(_parse_channel(ch, i))
    return tuple(channels)


def _parse_channel(ch: dict[str, Any], index: int) -> Channel:
    name = _req_str(ch, "name", f"channel #{index}")
    ident = _sanitize(name)

    inbound = ch.get("inbound")
    if not isinstance(inbound, dict):
        raise CorepointImportError(f"channel {name!r} requires an 'inbound' object")
    in_connector, in_call = _render_connector(inbound, name, inbound=True)

    # The export chooses this string, and it becomes BOTH the emitted ``inbound()`` connection name
    # and the module's filename stem (``import_corepoint`` writes ``out / f"{module_name}.py"``), so
    # it is untrusted text that reaches a filesystem write: fold it to a bare identifier, exactly as
    # the channel name above and the handler names below are folded. Mutation is right here rather
    # than a refusal, because the importer WRITES into a directory it created (it is not selecting an
    # existing file, so there is no basename-aliasing target to hand an attacker), and a fold that
    # collides with another channel's stem is already de-duplicated and reported by the writer's
    # ``assigned`` set. Sanitize at the source, not at the filename, so the stem and the connection
    # name it registers cannot desync.
    module_name = _connection_name(_sanitize(_opt_str(inbound, "name") or f"IB_{ident.upper()}"))

    dests_raw = ch.get("destinations", [])
    if not isinstance(dests_raw, list):
        raise CorepointImportError(f"channel {name!r} 'destinations' must be an array")
    destinations: list[Destination] = []
    for j, d in enumerate(dests_raw):
        if not isinstance(d, dict):
            raise CorepointImportError(f"channel {name!r} destination #{j} must be an object")
        d_connector, d_call = _render_connector(d, name, inbound=False)
        # Folded like the inbound name above, so the export cannot emit an ``outbound()`` the
        # loader refuses (BACKLOG #1107); handler ``destinations`` fold the same way to stay matched.
        d_name = _connection_name(_opt_str(d, "name") or _default_outbound(ident, j))
        destinations.append(Destination(d_name, d_connector, d_call))

    handlers_raw = ch.get("handlers")
    if not isinstance(handlers_raw, list) or not handlers_raw:
        raise CorepointImportError(f"channel {name!r} requires a non-empty 'handlers' array")
    all_dest_names = tuple(d.name for d in destinations)
    handlers: list[Handler] = []
    taken = set(_BOUND_NAMES)
    for k, h in enumerate(handlers_raw):
        if not isinstance(h, dict):
            raise CorepointImportError(f"channel {name!r} handler #{k} must be an object")
        handlers.append(_parse_handler(h, k, name, all_dest_names, taken))

    router_name = _opt_str(ch, "router") or f"{ident.lower()}_router"
    return Channel(
        module_name, in_connector, in_call, router_name, tuple(destinations), tuple(handlers)
    )


def _default_outbound(ident: str, index: int) -> str:
    # Trim the stem, not the result, so a cap can never cut off the ``_<n>`` that keeps two unnamed
    # destinations of one channel apart.
    return f"OB_{ident.upper()[: _CONNECTION_NAME_BUDGET - 16]}_{index + 1}"


def _parse_handler(
    h: dict[str, Any], index: int, channel: str, all_dests: tuple[str, ...], taken: set[str]
) -> Handler:
    raw_name = _opt_str(h, "name") or f"handler_{index + 1}"
    name = _unique_name(_def_name(raw_name), taken)
    actions_raw = h.get("actions", [])
    if not isinstance(actions_raw, list):
        raise CorepointImportError(
            f"channel {channel!r} handler {raw_name!r} 'actions' must be an array"
        )
    steps: list[Action | UnmappedAction] = []
    for a in actions_raw:
        if not isinstance(a, dict):
            raise CorepointImportError(
                f"channel {channel!r} handler {raw_name!r}: each action must be an object"
            )
        steps.append(_map_action(a))
    # A handler may target a subset of the channel's destinations; default to all of them.
    dests_raw = h.get("destinations")
    if dests_raw is None:
        dests = all_dests
    elif isinstance(dests_raw, list) and all(isinstance(x, str) for x in dests_raw):
        dests = tuple(_connection_name(x) for x in dests_raw)
    else:
        raise CorepointImportError(
            f"channel {channel!r} handler {raw_name!r} 'destinations' must be an array of names"
        )
    return Handler(name, tuple(steps), dests)


def _render_connector(spec: dict[str, Any], channel: str, *, inbound: bool) -> tuple[str, str]:
    """Render a connector spec to ``(connector_name, factory_call_source)``.

    Only ``mllp`` and ``file`` are modelled in the synthetic v1 schema; an unknown type is a structural
    error rather than a silent drop."""
    ctype = _req_str(spec, "connector", f"channel {channel!r} connector").lower()
    if ctype == "mllp":
        port = spec.get("port")
        if not isinstance(port, int) or isinstance(port, bool):
            raise CorepointImportError(
                f"channel {channel!r} mllp connector requires an integer 'port'"
            )
        if inbound:
            return "MLLP", f"MLLP(port={port})"
        host = _req_str(spec, "host", f"channel {channel!r} outbound mllp")
        return "MLLP", f"MLLP(host={_lit(host)}, port={port})"
    if ctype == "file":
        directory = _req_str(spec, "directory", f"channel {channel!r} file connector")
        if inbound:
            return "File", f"File(directory={_lit(directory)})"
        filename = _opt_str(spec, "filename")
        if filename is not None:
            return "File", f"File(directory={_lit(directory)}, filename={_lit(filename)})"
        return "File", f"File(directory={_lit(directory)})"
    raise CorepointImportError(
        f"channel {channel!r}: unknown connector type {ctype!r} (v1 supports 'mllp'/'file')"
    )


# --- the validated <Package> XML input layer ---------------------------------
#
# The real export is XML (see the module docstring). Everything below turns a ``<Package>`` into the
# SAME intermediate model the JSON layer produces, so the code generator is shared verbatim.


# Rich-text markup wrapper on ``@Data``. A Corepoint export stores each statement as *styled* text —
# syntax-colouring tags plus HTML entities, escaped again for the XML attribute. Strip the tags, then
# unescape the entities. Without this the leading token is a tag, not a verb, and the overwhelming
# majority of statements fail to classify: the single biggest schema surprise of the #105 validation.
#
# The tag strip is a split on ``>``, not ``re.sub(r"<[^>]+>", "", data)``. The two give the same
# output, but the regex retries from every ``<`` and scans to the end of the input each time when no
# ``>`` closes it, so an attribute of n ``<`` characters costs O(n^2). The attribute comes from an
# untrusted export, so that cost is the import's to bound.
def _strip_tags(data: str) -> str:
    """Remove every ``<`` + one-or-more non-``>`` + ``>`` tag, leftmost first, in linear time.

    Each ``>``-terminated piece holds at most one tag, the one opening at its first ``<``: a later
    ``<`` in the piece sits inside that tag. A piece whose first ``<`` is its last character is a bare
    ``<>``, which is not a tag, so it is kept with its ``>``. The piece after the last ``>`` has no
    closing ``>`` and is kept whole."""
    *closed, tail = data.split(">")
    kept: list[str] = []
    for piece in closed:
        start = piece.find("<")
        kept.append(piece[:start] if 0 <= start < len(piece) - 1 else piece + ">")
    kept.append(tail)
    return "".join(kept)


def strip_markup(data: str) -> str:
    """Recover the plain ``Verb operand …`` statement from a markup-wrapped ``@Data``/``@Comment``.

    Tag-strip first, then :func:`html.unescape` — that order is required, because the rich text
    double-escapes: an ``&amp;quot;`` in the file is a ``&quot;`` after the XML parse and a ``"`` only
    after the unescape. Unescaping first would resurrect ``<`` characters that the tag-strip would then
    eat out of the *statement*."""
    return html.unescape(_strip_tags(data)).strip()


# --- the ROLE layer: @Data markup is semantic, not decorative -----------------
#
# The rich-text wrapper on ``@Data`` does not merely colour the statement — each span carries a
# **semantic role class**, so the markup *is* the parse tree the exporter already computed. Flattening
# it (``strip_markup`` + :func:`tokenize_statement`) throws that away and fuses the operator's prose
# ``description`` into the statement, which is why a whitespace tokenizer sees hundreds of distinct
# shapes for one verb where the roles show a handful.
#
# Reading the roles instead is what makes operands recoverable: a ``path`` is addressed against the
# ``handle`` that precedes it, a ``literal`` is a value, a ``variable`` is a Corepoint variable, and
# ``detail``/``description`` are human text that must never be parsed as an operand.

# Tolerant of either quote style: the validated export writes ``class='keyword'``, but an exporter
# emitting double quotes must not silently fall out of the role layer (untrusted input, house rule).
# Spans NEST — the human ``detail`` label is written *inside* the ``path`` span it annotates — so the
# role scan is a stack, not a flat non-greedy match. Matching flatly folds the label into the path
# ("/PID-5-1 (Patient Name)"), which makes every path unresolvable for entirely the wrong reason.
# Tag and attribute names are case-insensitive in HTML, so ``<SPAN CLASS='keyword'>`` is a span too.
# Matched case-sensitively it fell out of the role layer into the flat reading, which applies neither
# the handle gate nor the write gates (BACKLOG #5556). Case is folded on the ASCII letters alone, as
# HTML folds it, by spelling each letter as a class: ``re.IGNORECASE`` would also fold a long s or a
# Kelvin sign into ``span`` or a class name. ``\s`` stays Unicode, so a span spaced with a no-break
# space is still read as roles, and its label, clone or send takes the role layer's gates.
_SPAN_OPEN = re.compile(r"<[Ss][Pp][Aa][Nn]\s+[Cc][Ll][Aa][Ss][Ss]=['\"]([A-Za-z-]+)['\"]\s*>")
_SPAN_CLOSE = re.compile(r"</[Ss][Pp][Aa][Nn]\s*>")

# Span class → the role this layer reasons about. Unlisted classes fall through to ``"text"`` so a
# future exporter class is inert rather than a crash — and is still visible in the token stream.
_ROLE_BY_CLASS = {
    "keyword": "keyword",  # the verb, and the grammar connectives the exporter styled
    "path": "path",  # a %tree/path operand
    "literal": "literal",  # a "quoted literal" value
    "variable": "variable",  # a $variable
    "input-handle": "handle",  # the action-list's INPUT message handle
    "other-handle": "handle",  # any other message handle (scratch/output)
    "numeral": "numeral",
    "detail": "detail",  # the human label rendered as "(...)" beside a path — NOT an operand
    "description": "description",  # the operator's trailing prose — NOT an operand
    "comment": "comment",
    "block": "block",
    "action-list-call-pass": "pass",
    "action-list-call-custom": "custom",
}

# Roles that are human text: they annotate the statement and must be dropped before operand matching
# (and re-emitted as a comment), never mistaken for a value.
_PROSE_ROLES = frozenset({"detail", "description", "comment"})


@dataclass(frozen=True)
class RoleToken:
    """One span of a markup-wrapped ``@Data``, tagged with the semantic role the exporter gave it.

    ``source_class`` keeps the raw span class, because ``input-handle`` and ``other-handle`` both map
    to the ``handle`` role but only the former identifies *the message this action-list transforms* —
    the distinction every genuine field mapping depends on."""

    role: str
    text: str
    source_class: str = ""


def parse_roles(data: str) -> tuple[RoleToken, ...]:
    """Split a markup-wrapped ``@Data`` into role-tagged tokens, in document order.

    Unspanned runs between spans become ``"text"`` tokens: those are the plain grammar connectives
    (``to``/``in``/``as``/``with``) the exporter did not style, and they carry the statement's shape.

    Each text run is attributed to its **innermost** enclosing span, so a ``detail`` label nested in a
    ``path`` span yields two tokens (the path, then its label) rather than one fused operand. The scan
    is tolerant by design: an unbalanced ``</span>`` simply pops to the enclosing role rather than
    raising, because the export is untrusted data.

    Returns ``()`` when the value carries no recognizable span at all. That alone is not a signal to
    fall back to the flat :func:`tokenize_statement` path: :func:`_unread_markup` decides whether
    the caller may (BACKLOG #5556)."""
    tokens: list[RoleToken] = []
    stack: list[str] = []
    saw_span = False
    pos = 0

    def flush(upto: int) -> None:
        run = strip_markup(data[pos:upto])
        if not run:
            return
        cls = stack[-1] if stack else ""
        tokens.append(RoleToken(_ROLE_BY_CLASS.get(cls, "text") if cls else "text", run, cls))

    # Each search runs again only once its match is consumed. Searching for both on every pass
    # rescanned the input to its end each time, so a run of one tag kind cost O(n^2) (#4036).
    opening = _SPAN_OPEN.search(data)
    closing = _SPAN_CLOSE.search(data)
    while pos < len(data):
        if opening is not None and opening.start() < pos:
            opening = _SPAN_OPEN.search(data, pos)
        if closing is not None and closing.start() < pos:
            closing = _SPAN_CLOSE.search(data, pos)
        if opening is None and closing is None:
            break
        if closing is None or (opening is not None and opening.start() < closing.start()):
            assert opening is not None
            flush(opening.start())
            stack.append(opening.group(1).lower())
            saw_span = True
            pos = opening.end()
        else:
            flush(closing.start())
            if stack:
                stack.pop()
            pos = closing.end()
    if not saw_span:
        return ()
    flush(len(data))
    return tuple(tokens)


def _unread_markup(data: str, roles: tuple[RoleToken, ...]) -> bool:
    """Whether :func:`parse_roles` read no span in ``data`` and :func:`strip_markup` changes it.

    The render emits no live write or send for such a statement. THE one test, asked by the
    render's write and send arms and by the handle scan alike, so the three cannot disagree on it.
    ADR 0086 §2(b″), first gap, states the rule and what follows from it (BACKLOG #5556)."""
    return not roles and strip_markup(data) != data.strip()


@dataclass(frozen=True)
class Operand:
    """One resolved operand of a statement — the unit a mapping matches against.

    ``kind`` is ``"path"`` (a message-tree address, always paired with the ``handle`` it is addressed
    against), ``"literal"``, ``"variable"``, or ``"numeral"``. ``primary`` marks a path addressed
    against the ``input-handle`` — the action-list's own message — which is the only case a
    :class:`Message` mutation can faithfully represent."""

    kind: str
    text: str
    handle: str = ""
    primary: bool = False
    # Whether a ``literal`` span carried its own quotes *inside* the span. The exporter is
    # inconsistent (most literals are wrapped, a large minority are bare), so the unwrap is
    # conditional and must happen exactly once — rendering a wrapped span verbatim would emit
    # ``set_field(msg, "MSH-6", "\"DEMO\"")``, a value carrying two stray quote characters.
    quoted: bool = False


def _literal_value(text: str) -> tuple[str, bool]:
    """``(value, was_quoted)`` for a ``literal`` span body.

    The exporter wraps most literal spans in their own quote characters and leaves a large minority
    bare, so the unwrap is **conditional and happens exactly once**: rendering a wrapped span verbatim
    puts two stray quotes inside the generated string. An unbalanced quote is not guessed — it comes
    back unwrapped so the caller can decline the statement rather than emit a half-stripped value."""
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        return text[1:-1], True
    return text, False


def _operands_from_roles(tokens: tuple[RoleToken, ...]) -> tuple[Operand, ...]:
    """Resolve role tokens into operands, pairing each ``path`` with the ``handle`` it follows.

    Prose roles are dropped (they annotate, they do not address anything) and ``text`` connectives are
    structural rather than operands. A ``handle`` with no following ``path`` is itself an operand — a
    whole-message reference, which is how ``MsgSend``/``MsgLog`` name their subject."""
    operands: list[Operand] = []
    pending: RoleToken | None = None
    for token in tokens:
        if token.role in _PROSE_ROLES or token.role == "text":
            continue
        if token.role == "handle":
            if pending is not None:
                operands.append(Operand("handle", pending.text, pending.text))
            pending = token
            continue
        if token.role == "path":
            handle = pending.text if pending is not None else ""
            primary = pending is not None and pending.source_class == "input-handle"
            operands.append(Operand("path", token.text, handle, primary))
            pending = None
            continue
        if pending is not None:
            operands.append(Operand("handle", pending.text, pending.text))
            pending = None
        if token.role == "literal":
            value, quoted = _literal_value(token.text)
            operands.append(Operand("literal", value, quoted=quoted))
        elif token.role in ("variable", "numeral"):
            operands.append(Operand(token.role, token.text))
    if pending is not None:
        operands.append(Operand("handle", pending.text, pending.text))
    return tuple(operands)


def _role_verb(tokens: tuple[RoleToken, ...]) -> str:
    """The statement's verb: the FIRST ``keyword`` span, or ``""`` when the statement leads with an
    operand (a ``$variable`` assignment) or carries no keyword at all."""
    for token in tokens:
        if token.role == "keyword":
            return token.text if _VERB.match(token.text) else ""
        if token.role in _PROSE_ROLES:
            continue
        if token.role in ("path", "literal", "variable", "handle", "numeral"):
            return ""  # leads with an operand — not a verb statement
    return ""


def _message_handles(action_list: Element) -> tuple[frozenset[str], frozenset[str]]:
    """``(subject, held)`` for an action-list: the handles its steps may be mapped against, and the
    handles known to hold ``msg``, which gate its role-parsed sends.

    A Corepoint action-list manipulates **several** messages at once (input, output, scratch), while a
    MessageFoundry Handler has exactly **one** ``msg``. So a field write is only faithfully
    representable when we can say *which* handle became ``msg`` — and in the validated corpus that is
    genuinely ambiguous for a large minority of lists (most lists carry 2+ handles, and more of them
    deliver a handle *other* than their input than deliver the input itself, so "the input handle" is
    the wrong answer).

    In a Handler, ``msg`` is the message that arrived **and** the message ``Send`` delivers. An
    inline step 1 send delivers a copy of ``msg`` as it stood at the send (the render site in
    :func:`_generate_construct` says which sends copy). Either way the subject is the list's **input** handle, and only when that same
    handle is what the list delivers. A list that builds a *separate* output tree and sends that has
    no equivalent at all: writing its fields onto ``msg`` would mutate the inbound message, which is
    not the message Corepoint was populating. (This is not hypothetical — more lists deliver a
    non-input handle than deliver the input one, which is exactly why "the input handle" alone is the
    wrong predicate.)

    ``held`` therefore requires exactly one distinct ``input-handle`` in the list, and is that handle
    **plus its whole-tree clones**. A clone — a ``MsgTreeCopy`` of the input's ROOT into another
    handle — holds exactly the input's content, so a write to it is a write to what ``msg`` will be; a
    *partial* copy is not, and is excluded, because the destination tree then holds only the sub-node
    that was copied. A handle that ALSO receives, in a copy the scan reads (a markup-free one is read
    as below), a whole-tree copy of anything else (another tree, a ``$variable``, a partial path) is not
    held, since its content may be that other thing; when that handle is the input itself, nothing
    is held. Whether Corepoint folds case is unverified, so an overwrite of a spelling that differs
    only in case counts as an overwrite of the handle, the input's included. A ``MsgCreate`` into a handle replaces it with a new
    message, so it counts as such a foreign copy, and a ``MsgCreate`` into the input holds nothing.
    Where the code below marks a replaced tree ``unnamed``, nothing is held either (BACKLOG #313).
    A markup-free ``MsgTreeCopy <source> to <handle>[/]`` counts as an overwrite of its destination
    from outside the clone set, since the scan does not read its source
    (:func:`_flat_copy_destination`). A copy into a ``$variable`` or a literal replaces no tree and
    is not counted. Nor is a role-parsed copy into a node INSIDE a handle (a partial path), or one
    :func:`_copies_into_a_node` passes: the render leaves it a TODO, as it leaves any write it does
    not map. A ``MsgTreeMerge`` and the other verbs that write into a tree without replacing it are
    not counted either. Holding nothing gates only role-parsed statements: a markup-free send or
    write takes the flat reading and is not gated by ``held`` (ADR 0086 §2(b″)). That gap stays
    with #313 step 2.

    ``subject`` is read from ``mapped``: ``held``, except in a list holding a markup-free send with
    a destination, where it is the reading without the ``MsgCreate``, markup-free copy,
    ``unnamed`` and case-folding rules above, as main read it. So the writes such a send carries
    map as main mapped them, and a role-parsed send is still gated by ``held``; ``subject`` may
    then name a handle ``held`` does not. ``subject`` is ``mapped`` when the scan reads no
    role-parsed send, the handle the live sends it reads deliver when every one of them delivers
    that same handle and it is in ``mapped``, and empty otherwise. Two held handles are two trees in Corepoint, and folding both onto one ``msg``
    would put a write meant for one into the other's send. An empty subject means
    :func:`_map_roles` maps no path-bearing statement, so each one it reads degrades to a TODO — the
    honest output, because a cross-message write rendered as ``msg.set`` silently mutates the wrong
    message. A write that takes the flat reading is not gated by the subject (ADR 0086 §2(b″)). On
    the step 1 path, a role-parsed ``MsgSend`` on a ``<Line>`` of anything outside ``held`` is
    refused by :func:`_send_refusal` (BACKLOG #313).

    The scan skips ``@Disabled`` statements exactly where :func:`_parse_statement` does, and reads each
    verb and kind through the same helpers. It is **flow-insensitive**: it does not see statement order
    or whether a copy sits in a branch, so a send that runs before its clone is made, or a clone made
    only on one branch, still counts as held. Modelling that is #313 step 2.

    A list holding a live element, other than a ``<Line>``, whose ``@Data`` is a statement
    (:func:`_label_statement`) holds nothing at all, whatever that statement is: the render only
    marks it, so the scan must not count a clone the render never made, nor miss an overwrite
    Corepoint may have run (BACKLOG #2632). So a clone or a send counts only on a ``<Line>``,
    the one place the render emits a statement."""
    inputs: set[str] = set()
    delivered: set[str] = set()
    root_copies: list[tuple[str, str]] = []  # (source handle, destination handle)
    # The #313 overwrites, kept apart so the reading that maps writes can leave them out.
    created: list[tuple[str, str]] = []
    unnamed = flat_send = False  # a replaced tree not named; a send the flat reading renders
    for elem in _live_elements(action_list):
        data = _attr(elem, "Data")
        tokens = parse_roles(data) if data else ()
        if _label_statement(elem):
            return frozenset(), frozenset()  # see the docstring: nothing is held
        line = _local(elem.tag).lower() == "line"
        if line and data and _unread_markup(data, tokens):
            # A send or a clone in markup the role layer does not read, which the render refuses
            # or leaves unmapped: which tree it sends or overwrites is not known (BACKLOG #5556).
            verb = _split_verb(strip_markup(data))[0]
            if _statement_kind("line", verb) == "send":
                delivered.add("")  # "" is never held, as for a role-parsed send of no handle
            elif verb.lower() == "msgtreecopy":
                return frozenset(), frozenset()
            elif verb.lower() == "msgcreate":
                unnamed = True
            continue
        if not tokens:
            flat = strip_markup(data) if data else ""
            verb = _split_verb(flat)[0] if flat else ""
            if line and _statement_kind("line", verb) == "send":
                # Only one with a destination; one in a dead branch counts too.
                flat_send = flat_send or bool(_send_args(_split_verb(flat)[1]))
            elif verb.lower() in _REPLACING_VERBS:
                dst = _flat_copy_destination(flat)
                # Its source is not read, so it counts as foreign. Both spellings, with and without
                # the root ``/``, so a role-parsed handle spelled either way matches it. A
                # MsgCreate, or a copy into no bare handle, replaces a tree not known.
                if dst:
                    created += [("", dst), ("", dst + "/")]
                else:
                    unnamed = True
            continue  # no span read, and not a Line in unread markup: no handle roles to learn from
        inputs.update(t.text for t in tokens if t.source_class == "input-handle")
        # Every live element's handles count, an unmodelled tag included. Past the rule above, a
        # root copy or a send can only sit on a ``<Line>``.
        verb = _statement_verb(tokens, _split_verb(strip_markup(data))[0])
        operands = _operands_from_roles(tokens)
        if _statement_kind(_local(elem.tag), verb) == "send":
            delivered.add(_first_tree(operands))  # "" is never held
        elif verb.lower() == "msgtreecopy":
            if len(operands) != 2:
                # An indexed copy into a node inside a handle replaces no tree; any other copy
                # without two operands overwrites a tree the scan cannot name (#313).
                unnamed = unnamed or not _copies_into_a_node(tokens)
                continue
            src, dst = (_whole_tree(o) for o in operands)
            if dst:
                # A source that is not a whole tree ("") overwrites ``dst`` with something foreign.
                root_copies.append((src, dst))
            elif operands[1].kind == "path" and not operands[1].handle:
                unnamed = True  # a path in no handle: tree not known (#313)
        elif verb.lower() == "msgcreate":
            # A MsgCreate replaces its handle with a new message, foreign to every other tree.
            dst = _first_tree(operands)
            if dst:
                created.append(("", dst))
            else:
                unnamed = True  # which tree it replaces is not known (#313)
    if len(inputs) != 1:
        return frozenset(), frozenset()
    source = next(iter(inputs))
    # Whether Corepoint folds case is unverified, so a handle overwritten under any spelling that
    # differs only in case counts as overwritten, the input and every clone alike.
    held = frozenset() if unnamed else _held_from(source, root_copies + created, str.casefold)
    # A markup-free send is not gated by ``held``. So beside one with a destination, in a dead
    # branch too, writes are mapped against the reading without the #313 overwrites, as main
    # mapped them, and only the role-parsed sends are gated by them.
    mapped = _held_from(source, root_copies, str) if flat_send else held
    if not delivered:
        return mapped, held
    # Only the ONE delivered tree is msg. A write to another held handle (the input after it was
    # cloned, or a clone that is never sent) would otherwise land in the delivered message.
    return (
        frozenset(delivered) if len(delivered) == 1 and delivered <= mapped else frozenset()
    ), held


def _held_from(
    source: str, root_copies: list[tuple[str, str]], fold: Callable[[str], str]
) -> frozenset[str]:
    """``source`` and its clones, less every handle overwritten from outside the clone set, compared
    under ``fold``; empty where ``source`` itself is so overwritten."""
    same = _clones_of(source, root_copies)
    while True:
        # A handle overwritten from outside the clone set may hold that other tree instead. Drop it,
        # and every copy into or out of it, until nothing more drops.
        foreign = {fold(dst) for src, dst in root_copies if src not in same}
        if fold(source) in foreign:
            return frozenset()
        kept = [(s, d) for s, d in root_copies if fold(s) not in foreign and fold(d) not in foreign]
        narrowed = _clones_of(source, kept)
        if narrowed == same:
            return frozenset(same)
        same = narrowed


def _clones_of(source: str, root_copies: list[tuple[str, str]]) -> set[str]:
    """``source`` plus every handle a chain of root copies reaches from it, only ever forward."""
    same = {source}
    for _ in range(len(root_copies)):
        grew = {dst for src, dst in root_copies if src in same}
        if grew <= same:
            break
        same |= grew
    return same


def _live_elements(action_list: Element) -> list[Element]:
    """Every element under ``action_list`` in document order, less each ``@Disabled`` subtree.

    A ``<List>``/``<Actions>`` wrapper carrying ``@Disabled`` is skipped like any other element:
    :func:`_switch_off` renders what it holds commented out, and the scan must see only the
    statements the render emits. Both ask :func:`_is_disabled` (BACKLOG #2526)."""
    live: list[Element] = []
    stack = list(reversed(list(action_list)))
    while stack:
        elem = stack.pop()
        if _is_disabled(elem):
            continue
        live.append(elem)
        stack.extend(reversed(list(elem)))
    return live


#: The verbs whose statement replaces a whole message tree, as the handle scan reads them.
_REPLACING_VERBS = frozenset({"msgtreecopy", "msgcreate"})


def _copies_into_a_node(tokens: tuple[RoleToken, ...]) -> bool:
    """Whether a role-parsed ``MsgTreeCopy`` the role layer splits into more than two operands has
    one cut, a ``to`` (unstyled or styled as a keyword; any other unstyled text is a cut too), with
    an operand before it, a first operand after it that is a path into a node INSIDE a handle, as
    an indexed ``%OUT/OBX[$i]`` is, and no later operand read as a handle. :func:`_message_handles`
    then does not count it, as a copy into a tree rather than a replacement of one. This reads
    spans; it does not prove one destination. An index on the root itself (``%OUT/[$i]``) is not a
    node (BACKLOG #313)."""
    cuts = [
        i
        for i, t in enumerate(tokens)
        if (t.role == "text" and t.text.strip())
        or (t.role == "keyword" and t.text.strip().lower() == "to")
    ]
    if len(cuts) != 1 or tokens[cuts[0]].text.strip().lower() != "to":
        return False
    source = _operands_from_roles(tokens[: cuts[0]])
    target = _operands_from_roles(tokens[cuts[0] + 1 :])
    return (
        bool(source)
        and bool(target)
        and target[0].kind == "path"
        and bool(target[0].handle)
        and not _is_root_path(target[0].text.split("[", 1)[0])
        and not any(o.handle for o in target[1:])
    )


def _flat_copy_destination(statement: str) -> str:
    """The handle a markup-free ``MsgTreeCopy <source> to <handle>[/]`` replaces as a whole tree, or
    ``""`` for any other statement, a markup-free ``MsgCreate`` included (BACKLOG #313)."""
    parts = tokenize_statement(statement)
    if len(parts) != 4 or parts[0].lower() != "msgtreecopy" or parts[2].lower() != "to":
        return ""
    dst = parts[3].removesuffix("/")
    return dst if _HANDLE_NAME.fullmatch(dst) else ""


def _first_tree(operands: tuple[Operand, ...]) -> str:
    """The handle the FIRST operand names as a whole tree, or ``""``: the tree a send delivers and
    a ``MsgCreate`` replaces, as :func:`_message_handles` and :func:`_send_refusal` read it. The
    step 2 gate and :class:`_Binder` read a statement's handles on their own."""
    return _whole_tree(operands[0]) if operands else ""


def _whole_tree(operand: Operand) -> str:
    """The handle ``operand`` names as a WHOLE message tree (``%OUT`` or ``%OUT/``), or ``""`` for
    anything else: a ``$variable``, a partial path, a literal."""
    if operand.kind == "handle":
        return operand.text
    if operand.kind == "path" and operand.handle and _is_root_path(operand.text):
        return operand.handle
    return ""


def _is_root_path(text: str) -> bool:
    """Whether a ``path`` span addresses a tree's ROOT (``/``) rather than a node inside it."""
    return not text.split(" (", 1)[0].strip().strip("/").strip()


def _role_prose(tokens: tuple[RoleToken, ...]) -> str:
    """The operator's own prose (``description``/``comment`` spans), joined — preserved as a comment.

    Kept separate from the statement so it is neither parsed as an operand nor silently discarded."""
    return " ".join(t.text for t in tokens if t.role in ("description", "comment") and t.text)


# XML element tags. Compared case-insensitively on the LOCAL name (a namespaced export yields
# ``{urn:…}List``), because the export is untrusted data and tolerant parsing is the house rule.
_LIST_TAGS = frozenset({"list", "actions"})
_CONTAINER_KIND_BY_TAG = {
    "block": "block",
    "call": "call",
    "case": "case",
    "foreach": "for",
    "if": "if",
    "loop": "while",
    "try": "try",
}
_STATEMENT_TAGS = frozenset({"line", *_CONTAINER_KIND_BY_TAG})

# Verbs that ARE control flow rather than a transform step. Keyed by the lower-cased verb so a
# ``<Line Data="ForEach …">`` (the verb carried on a plain line) lands on the same node as a
# ``<Foreach>`` element — the export uses both spellings for the same construct.
_KIND_BY_VERB = {
    "if": "if",
    "elseif": "elif",
    "else": "else",
    "foreach": "for",
    "loop": "while",
    "loopexit": "break",
    "try": "try",
    "catch": "except",
    "choosefrom": "case",
    "case": "case",
    "matching": "match",
    "msgsend": "send",
    "actionlistcall": "call",
    "returns": "exit",
    "actionlistexit": "exit",
    "actionliststop": "exit",
}

# Verbs this importer reads as a STATEMENT on a ``<Line>``, lower-cased: the writes it maps or
# binds, the clone the handle scan counts, a log and a send. :func:`_label_statement` reads the
# ``@Data`` of every other element against it, because no word list tells prose from every verb.
# Kept by hand and apart from the gate's allow-list, on purpose: taking a verb OFF that list
# narrows the gate, and must not turn the verb back into a label here. A test holds it a superset.
_STATEMENT_VERBS = frozenset(
    {"itemappend", "itemclear", "itemcopy", "msgcreate", "msglog", "msgsend", "msgtreecopy"}
)
# What the marker says for such a statement (:func:`_label_marker`), ahead of the statement itself.
# Kept short: the two share one 200-character comment. It says "role-marked" because the scan
# reads handles from role markup alone: a flat-read write or send on a ``<Line>`` of such a list
# names no handle the scan can read, and still renders as it does in any other list.
_LABEL_STATEMENT_WHY = (
    "not on a Line, so it may never have run; nothing is mapped and no role-marked handle here "
    "is taken to be msg"
)
# The tail every refused ``MsgSend`` ends with, whichever cause it names.
_REFUSES_MSG = "the import refuses to send msg in its place"
# Why a ``MsgSend`` in a Block's or a Call's ``@Data`` is refused, whatever it names. It is the
# one statement off a ``<Line>`` that is not marked with a comment alone. main renders it where it
# sits: as a delivery, as a refusal that raises, or as a bare TODO when it names no destination and
# is not refused. A comment in place of the refusal would leave a handler that returns nothing, so
# the message would be FILTERED where main sent it to ERROR. The head must never be quieter than
# main (ADR 0086 §2(b.4)), so it raises here wherever main renders the send at all.
_LABEL_SEND_REFUSAL = f"MsgSend is {_LABEL_STATEMENT_WHY}; {_REFUSES_MSG}"
# Why a statement on a ``<Line>`` in markup the role layer does not read (:func:`_unread_markup`) is
# not mapped, and why such a ``MsgSend`` is refused: nothing in it says which handle it writes or
# sends, so it is treated as :func:`_send_refusal` treats a role-parsed send of a handle it cannot
# identify. Read flat, a write landed on msg and a send delivered msg in place of whatever it named
# (BACKLOG #5556).
_UNREAD_MARKUP_WHY = (
    "marked up in a form this import does not read, so it names no message handle this import "
    "can identify as msg"
)
_UNREAD_MARKUP_SEND_REFUSAL = f"MsgSend is {_UNREAD_MARKUP_WHY}; {_REFUSES_MSG}"

# Kinds that continue an enclosing construct instead of standing alone, and what may adopt them.
_BRANCH_PARENT = {"elif": "if", "else": "if", "except": "try", "match": "case"}
# The constructs a sibling branch marker may continue (:func:`_adopt_branch`).
_CHAIN_KINDS = frozenset(_BRANCH_PARENT.values())

# Kinds whose body is emitted INSIDE a Python block — under a dead placeholder condition, or in a loop
# that rewrites the same occurrence each pass. A statement anywhere beneath one of these is not
# unambiguous, so no field write may be emitted there (see :func:`_map_roles`).
_NESTING_KINDS = frozenset({"if", "elif", "else", "for", "while", "try", "except", "case", "match"})

# An HL7 field path in the ``SEG-F[.C[.S]]`` grammar :class:`Message` understands.
_HL7_PATH = re.compile(r"^[A-Za-z0-9]{3}-\d+(?:\.\d+){0,2}$")


def _local(tag: str) -> str:
    """The local name of a (possibly namespaced) XML tag: ``{urn:x}List`` → ``List``."""
    return tag.rsplit("}", 1)[-1]


def _attr(elem: Element, name: str) -> str:
    """Case-insensitively read attribute ``name``, or ``""``. Untrusted input: never assume casing."""
    lowered = name.lower()
    for key, value in elem.attrib.items():
        if _local(key).lower() == lowered:
            return value
    return ""


def _disabled_scope(elem: Element, parents: dict[Element, Element]) -> tuple[str, str] | None:
    """``(tag, label)`` of the nearest ``@Disabled`` self-or-ancestor of ``elem``, else ``None``.

    ``@Disabled`` switches off a whole **subtree**, so an ``<ActionList>`` — or the ``<Package>`` around
    it — carrying the attribute switches off every statement beneath it. The statement-level check in
    :func:`_parse_statement` never sees those elements (it only runs on the statement children of a
    ``<List>``), so without this walk an action-list an operator switched OFF before exporting came back
    ON as live code, with a live ``MsgSend``, a declared outbound and a summary reporting zero disabled
    — the exact accept-and-drop inversion ``@Disabled`` must never produce."""
    node: Element | None = elem
    while node is not None:
        if _is_disabled(node):
            return _local(node.tag), _attr(node, "Name") or _attr(node, "Desc")
        node = parents.get(node)
    return None


def _is_disabled(elem: Element) -> bool:
    """Whether ``@Disabled`` marks this element (and its whole subtree) as not-live.

    Present-and-not-falsey wins: exporters write ``Disabled="1"``/``"true"``/``"yes"``, and a bare
    ``Disabled=""`` is treated as absent so an empty attribute cannot silently kill live code."""
    return _attr(elem, "Disabled").strip().lower() not in ("", "0", "false", "no")


def tokenize_statement(statement: str) -> list[str]:
    """Split a markup-stripped statement into ``Verb`` + operand tokens.

    Whitespace separates tokens *except* inside a ``"string literal"``, a ``[bracketed option]``, or a
    ``(parenthesised condition)`` — the grouping forms of the validated grammar — so a condition or a
    literal containing spaces survives as one token. Depth-tracked rather than regex-matched, so a
    nested ``(a (b))`` does not terminate early. Tolerant by design: an unbalanced quote/bracket ends
    at the statement rather than raising, because the export is untrusted data."""
    tokens: list[str] = []
    buf: list[str] = []
    parens = 0
    brackets = 0
    in_quote = False
    for ch in statement:
        if in_quote:
            buf.append(ch)
            in_quote = ch != '"'
            continue
        if ch == '"':
            in_quote = True
        elif ch == "(":
            parens += 1
        elif ch == ")":
            parens = max(0, parens - 1)
        elif ch == "[":
            brackets += 1
        elif ch == "]":
            brackets = max(0, brackets - 1)
        elif ch.isspace() and parens == 0 and brackets == 0:
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


_VERB = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def _split_verb(statement: str) -> tuple[str, list[str]]:
    """``(verb, operands)`` for a stripped statement; ``verb`` is ``""`` when the head is not a verb."""
    tokens = tokenize_statement(statement)
    if not tokens or not _VERB.match(tokens[0]):
        return "", tokens
    return tokens[0], tokens[1:]


def _message_path(token: str) -> str | None:
    """Recover an HL7 ``SEG-F[.C[.S]]`` path from a ``%tree/path`` operand, or ``None``.

    A Corepoint ``%`` operand addresses a node in a *named message tree*; only the leaf carries the HL7
    coordinates, so the last path segment is what :class:`Message` can address (``%ADT/PID-5.1`` →
    ``PID-5.1``). Anything that does not land on the HL7 grammar — a named tree node, a ``$variable``,
    a literal — returns ``None`` and the statement degrades to a TODO. **Never guess a path**: a wrong
    path silently writes the wrong field, which is worse than an unmapped marker (count-and-log)."""
    if not token.startswith("%"):
        return None
    leaf = token[1:].split("/")[-1]
    return leaf if _HL7_PATH.match(leaf) else None


# A Corepoint path LEAF: a 3-character segment id followed by hyphen-separated coordinates. Corepoint
# writes ``PID-5-1`` where :class:`Message` writes ``PID-5.1`` — the same address in a different
# punctuation, so the translation is mechanical and faithful (never a guess). Getting this wrong is
# what made every path look unresolvable: nothing in the export is dot-separated.
_COREPOINT_LEAF = re.compile(r"^([A-Za-z0-9]{3})((?:-\d+){1,3})$")
# A bare segment reference (``/OBX``) — not a field address, but what ForEach/MsgTreeCopy iterate over.
_COREPOINT_SEGMENT = re.compile(r"^[A-Za-z0-9]{3}$")


def _path_leaf(text: str) -> str:
    """The addressable leaf of a ``path``-span body, with the exporter's human label removed.

    A path span carries its own label as *unspanned* text inside the span (``/PID-5-1 (Patient Name)``)
    — the parenthetical is display text, not part of the address, so it is cut before the leaf is read.
    Without the cut every path looks like an unresolvable named node."""
    body = text.split(" (", 1)[0]
    return body.strip().strip("/").split("/")[-1].strip()


def _corepoint_path(text: str) -> str | None:
    """Translate a Corepoint ``path``-span body into a :class:`Message` ``SEG-F[.C[.S]]`` path.

    The span body is a tree address (``/PID-5-1``, ``/Patient/Name``); only the **leaf** carries HL7
    coordinates, and only when it is a segment id plus 1–3 hyphen-separated numbers. A named tree node
    (``/Patient/Name``), a bare segment, or anything else returns ``None`` so the statement degrades to
    a TODO — :func:`_message_path`'s rule that a wrong path is worse than a marker still governs."""
    leaf = _path_leaf(text)
    if _HL7_PATH.match(leaf):  # already dotted (a tolerant exporter, or the synthetic model)
        return leaf
    match = _COREPOINT_LEAF.match(leaf)
    if match is None:
        return None
    coords = match.group(2).split("-")[1:]
    return f"{match.group(1)}-{coords[0]}" + ("." + ".".join(coords[1:]) if len(coords) > 1 else "")


def _corepoint_segment(text: str) -> str | None:
    """The segment id a ``path`` span addresses when it names a whole segment (``/OBX``), else ``None``."""
    leaf = _path_leaf(text)
    return leaf.upper() if _COREPOINT_SEGMENT.match(leaf) else None


def _string_literal(token: str) -> str | None:
    """The inner text of a ``"quoted literal"`` operand, or ``None`` when the token is not one."""
    if len(token) >= 2 and token.startswith('"') and token.endswith('"'):
        return token[1:-1]
    return None


def _option(token: str) -> str | None:
    """The inner text of a ``[bracketed option]`` operand, or ``None``."""
    if len(token) >= 2 and token.startswith("[") and token.endswith("]"):
        return token[1:-1].strip() or None
    return None


def _first_path(operands: list[str]) -> str | None:
    """The first operand that resolves to an HL7 path — the intended target named in a TODO marker."""
    for token in operands:
        path = _message_path(token)
        if path is not None:
            return path
    return None


def _map_statement(verb: str, operands: list[str], statement: str) -> Action | UnmappedAction:
    """Map one *executable* statement onto the v1 vocabulary, or degrade it to an :class:`UnmappedAction`.

    Deliberately narrow: a verb maps only where the vocabulary helper is a genuine equivalent **and**
    every operand resolves (an HL7 path for a field, a quoted literal for a value). A ``$variable``
    operand, a whole-subtree copy (``MsgTreeCopy``), a message lifecycle/logging/alerting verb, or a
    resolvable-looking-but-not-HL7 tree path all fall through to the TODO marker rather than emit code
    that would be confidently wrong."""
    if verb == "ItemCopy" and len(operands) == 2:
        dst = _message_path(operands[1])
        if dst is not None and not _is_framing_path(dst):
            src = _message_path(operands[0])
            if src is not None:
                return Action(verb, "copy_field", (_lit(src), _lit(dst)))
            literal = _string_literal(operands[0])
            if literal is not None:
                # A literal source is a set, not a copy — the same statement Corepoint writes as a copy
                # from a constant. ``set_field`` is the exact vocabulary equivalent.
                return Action(verb, "set_field", (_lit(dst), _lit(literal)))
    elif verb == "ItemClear" and len(operands) == 1:
        target = _message_path(operands[0])
        if target is not None and not _is_framing_path(target):
            # Clearing a field is exactly setting it empty (``Message.set`` re-encodes structurally).
            return Action(verb, "set_field", (_lit(target), _lit("")))
    elif verb == "ItemAppend" and len(operands) == 2:
        target = _message_path(operands[0])
        suffix = _string_literal(operands[1])
        if target is not None and suffix is not None and not _is_framing_path(target):
            return Action(verb, "append_to_field", (_lit(target), _lit(suffix)))

    reason = (
        f"no v1 vocabulary mapping for Corepoint {verb}"
        if verb
        else "statement does not begin with a verb"
    )
    # The recovered target rides into the marker text, exactly as on the validated role-parsed path
    # (:func:`_decline`) — never into a live ``msg.set`` line. It goes AHEAD of the quoted statement
    # because the statement is the unbounded part: :func:`_generate_steps` elides the marker, and the
    # target is the half a migrator cannot reconstruct from the export by eye.
    target = _first_path(operands)
    lead = f"{reason}; intended target {target}" if target is not None else reason
    return UnmappedAction(verb or "<unparsed>", f"{lead}: {statement}")


def _subject_field(operand: Operand, subject: frozenset[str]) -> str | None:
    """The :class:`Message` path this operand addresses, or ``None`` if it is not ``msg``'s own field.

    Three conditions, all required: the list has an unambiguous subject handle, the operand addresses
    **that** handle, and its leaf resolves to HL7 coordinates. Relaxing any one of them produces code
    that writes a real field with the wrong value — the failure mode this importer exists to avoid."""
    if operand.kind != "path" or operand.handle not in subject:
        return None
    return _corepoint_path(operand.text)


def _decline_reason(operands: tuple[Operand, ...], subject: frozenset[str]) -> str:
    """Why a role-parsed statement could not be mapped — named precisely so a human can act on it.

    A generic "no mapping" marker makes 5,000 TODOs look identical; naming the *cause* is what lets a
    migrator triage them (a cross-message write needs a second Handler; an unresolvable node path needs
    a field decision; a variable needs hand-written Python)."""
    paths = [o for o in operands if o.kind == "path"]
    if not subject and paths:
        return (
            "the action-list works on several messages and none is identifiably the one delivered"
        )
    if any(o.handle not in subject for o in paths):
        return "addresses a different message than the one this handler delivers (cross-message)"
    if any(_corepoint_path(o.text) is None for o in paths):
        return "path names a message-tree node with no HL7 field coordinates"
    if any(o.kind == "variable" for o in operands):
        return "operand is a Corepoint $variable, which has no Handler equivalent"
    resolved = [p for p in (_corepoint_path(o.text) for o in paths) if p is not None]
    if any(_is_framing_path(p) for p in resolved):
        return (
            "names a header's delimiter field (MSH-1/MSH-2, or field 1 or 2 of BHS/FHS) — "
            "Message.set refuses a write that would change a delimiter there"
        )
    if any(p.split("-", 1)[0].upper() not in _SINGLE_OCCURRENCE for p in resolved):
        return (
            "segment can repeat and the Corepoint path carries no occurrence — Message.set would "
            "always write the first; confirm which occurrence was meant"
        )
    return "no v1 vocabulary mapping"


# Segments HL7 defines as occurring at most once per message. A Corepoint path carries no occurrence
# subscript — occurrence is implied by the enclosing loop — while ``Message.set`` always writes the
# FIRST occurrence. So a write is only unambiguous on a segment that cannot repeat; on a repeating one
# (OBX, NK1, DG1, …) the importer would silently pick occurrence 1. Deliberately a small allowlist:
# being absent from it costs a TODO marker, being wrongly in it costs a silently misplaced value.
_SINGLE_OCCURRENCE = frozenset(
    {"MSH", "EVN", "PID", "PD1", "PV1", "PV2", "MRG", "ACC", "UB1", "UB2"}
)


# ``MSH-1``/``MSH-2`` are the field separator and the encoding characters. A write that changed either
# would leave the rest of the message on the old delimiters, so ``Message.set`` now refuses one
# (BACKLOG #5972); an emitted write would fail in the Handler at run time. Never emit a write to either.
def _is_framing_path(path: str) -> bool:
    """Whether ``path`` is MSH-1 or MSH-2 or a component of either (``MSH-2.1``, ``MSH-02``), or
    field 1 or 2 of a ``BHS``/``FHS`` header: the delimiter fields ``Message.set`` guards. Read
    with the engine's own path parser, so the two cannot disagree on a spelling."""
    try:
        seg, fld, _comp, _sub = parse_path(path.upper())
    except ValueError:
        return False
    return _builtin_hl7.is_delimiter_field(seg, fld)


# The connectives each mappable verb is allowed to carry. Anything outside its set means the statement
# said something the mapping does not model, so the statement is declined rather than approximated.
_VERB_CONNECTIVES = {
    "itemcopy": frozenset({"to"}),
    "itemclear": frozenset[str](),
    "itemappend": frozenset({"to"}),
}


def _writable(path: str | None) -> bool:
    """Whether a resolved path may be *written* — single-occurrence segment, never the framing fields."""
    if path is None or _is_framing_path(path):
        return False
    return path.split("-", 1)[0].upper() in _SINGLE_OCCURRENCE


def _map_roles(
    verb: str,
    operands: tuple[Operand, ...],
    subject: frozenset[str],
    *,
    connectives: tuple[str, ...],
    qualified: bool,
    in_control: bool,
) -> Action | UnmappedAction | None:
    """Map a **role-parsed** statement onto the vocabulary, or ``None`` to decline.

    Declining is the common, correct outcome: the caller turns it into a TODO marker carrying
    :func:`_decline_reason`. Only genuine equivalences are emitted — the operand order follows the
    export's own ``<source> to <destination>`` grammar, which is the reverse of the superseded JSON
    model's ``(target, value)`` argument order for ``ItemAppend``."""
    lowered = verb.lower()
    allowed = _VERB_CONNECTIVES.get(lowered)
    if allowed is None:
        return None
    # Guards that apply to every field write, checked before any per-verb shape.
    if qualified or not {c.lower() for c in connectives} <= allowed:
        return None
    if in_control:
        # Inside an If/ForEach/Loop/Try the statement is conditional or repeated in the SOURCE, but the
        # emitted condition is a dead placeholder and the loop is `for _item in []`. A real call there
        # would run under a condition nobody wrote — and in a loop it would rewrite occurrence 1 every
        # pass. Only a top-level statement is unambiguous, so only a top-level statement maps.
        return None

    if lowered == "itemcopy" and len(operands) == 2:
        dst = _subject_field(operands[1], subject)
        if _writable(dst):
            assert dst is not None
            if operands[0].kind == "literal" and operands[0].quoted:
                # A constant source is a set, not a copy — the vocabulary's exact equivalent. Only a
                # QUOTED literal is taken: a bare literal span is the exporter's un-delimited form and
                # its extent is not reliably recoverable.
                return Action(verb, "set_field", (_lit(dst), _lit(operands[0].text)))
            src = _subject_field(operands[0], subject)
            if src is not None:
                # NOT mapped to ``copy_field``: it writes "" when the source is absent, which would
                # CLEAR a populated destination, and nothing in the export says Corepoint does that
                # rather than leave the destination untouched. Declined deliberately (see _decline).
                return None
    elif lowered == "itemclear" and len(operands) == 1:
        target = _subject_field(operands[0], subject)
        if _writable(target):
            assert target is not None
            # Clearing is setting empty; ``Message.set`` re-encodes structurally.
            return Action(verb, "set_field", (_lit(target), _lit("")))
    elif lowered == "itemappend" and len(operands) == 2:
        # ``ItemAppend "<suffix>" to <target>`` — value FIRST, target second.
        target = _subject_field(operands[1], subject)
        if _writable(target) and operands[0].kind == "literal" and operands[0].quoted:
            assert target is not None
            return Action(verb, "append_to_field", (_lit(target), _lit(operands[0].text)))
    return None


def _decline(verb: str, operands: tuple[Operand, ...], subject: frozenset[str]) -> UnmappedAction:
    """Turn a declined role-parsed statement into a TODO marker that says *why*, and emits no code.

    The recovered target is the first operand that is genuinely ``msg``'s own field, so the hand-finish
    keeps the intended field visible without inventing one when nothing resolves."""
    # NO live stub. The "best-effort passthrough" ``msg.set(p, msg.field(p) or "")`` is not the inert
    # marker its comment claimed: ``Message.set`` RAISES ``KeyError`` on an absent segment, and on a
    # present segment with an absent field it *materialises* the field and its empty components on the
    # wire. A line whose only job is to stay visible must not be able to change the message or
    # dead-letter it, so the recovered target rides into the comment instead. Every other
    # ``UnmappedAction`` site now does the same (#1681); this one did it first.
    target = next(
        (field for field in (_subject_field(o, subject) for o in operands) if field is not None),
        None,
    )
    reason = _decline_reason(operands, subject)
    detail = f"{reason}; intended target {target}" if target else reason
    return UnmappedAction(verb, detail)


def _role_send_args(operands: tuple[Operand, ...]) -> tuple[str, ...]:
    """The rendered destination-name literal for a role-parsed ``MsgSend``, or ``()``.

    The validated grammar is ``MsgSend <handle> to connection "<name>"``, so the destination is the
    statement's first **literal** — precise where the flat heuristic had to guess at the first quoted
    token. Sanitized in one place, exactly as :func:`_send_args`, so a hostile name cannot ride into the
    generated wiring as a traversal path."""
    for operand in operands:
        if operand.kind == "literal" and operand.text.strip():
            return (_lit(_connection_name(_sanitize(operand.text))),)
    return ()


def _send_refusal(operands: tuple[Operand, ...], held: frozenset[str]) -> str:
    """Why a role-parsed ``MsgSend`` must not render as ``Send(dest, msg)``, or ``""`` when it may.

    A Handler has one ``msg``: the inbound message. A ``MsgSend`` that names another handle (a scratch
    or output tree the list built) would render as a send of ``msg`` and deliver the unmodified input
    in place of the message Corepoint built. So the render raises at the send site instead
    (BACKLOG #313, step 1). Dropping the send would make the handler filter silently.

    It fails CLOSED: a send is allowed only when :func:`_whole_tree` names a handle in ``held``, the
    same reading :func:`_message_handles` uses to fill ``delivered``. A ``$variable``, a partial path
    or no handle at all is refused, because which message it sends is not known. A send on a
    ``<Line>`` with no roles never reaches here: :func:`_unread_markup` decides between
    :data:`_UNREAD_MARKUP_SEND_REFUSAL` and the flat reading. A send off a ``<Line>`` takes
    :data:`_LABEL_SEND_REFUSAL` instead, whatever its roles.
    The handle is untrusted and unbounded, so it is flattened and elided before it enters the
    text."""
    sent = _first_tree(operands)
    if sent and sent in held:
        return ""
    refuse = _REFUSES_MSG
    if not sent:
        return f"MsgSend names no message handle this import can identify as msg; {refuse}"
    handle = _comment_text(sent, 60)
    if not held:
        # No cause is named: the scan also holds nothing where it cannot read a replacement.
        return f"MsgSend delivers {handle}, and no handle in this action-list is known to be msg; {refuse}"
    return (
        f"MsgSend delivers {handle}, which is not the input handle or a whole-tree clone of it, "
        f"so it is not msg; {refuse}"
    )


def _split_branches(steps: list[Step]) -> tuple[tuple[Step, ...], tuple[Control, ...]]:
    """Split a container body at its branch markers into ``(body, branches)``.

    The export writes ``Else``/``ElseIf``/``Catch``/``Matching`` as ordinary statements *inside* the
    construct's own ``<List>``, so everything after such a marker belongs to that branch. Walk once
    to keep successive branches siblings without consuming stack space for a wide list."""
    body: tuple[Step, ...] = ()
    branches: list[Control] = []
    marker: Control | None = None
    start = 0
    for i, step in enumerate(steps):
        if _opens_a_branch(step):
            if marker is None:
                body = tuple(steps[:i])
            else:
                branches.append(replace(marker, body=(*marker.body, *steps[start:i])))
            marker = step
            start = i + 1
    if marker is None:
        return tuple(steps), ()
    branches.append(replace(marker, body=(*marker.body, *steps[start:])))
    return body, tuple(branches)


def _opens_a_branch(step: Step) -> TypeGuard[Control]:
    """Whether ``step`` is a branch marker in the in-body form: one holding no statement of its
    own, so the steps after it in its construct's own list are its branch (:func:`_split_branches`).

    A label marker is no statement: a ``<List Data="MsgLog …"/>`` inside a ``Catch`` line leaves
    it a branch marker, and the label marker leads the branch."""
    return (
        isinstance(step, Control)
        and step.kind in _BRANCH_PARENT
        and all(isinstance(inner, LabelMarker) for inner in step.body)
    )


def _structural_kind(step: Step) -> str:
    """The kind the branch-group test reads for ``step``, or ``""`` for a leaf.

    A label demoted from a call answers with the kind it had, so demoting it changes the shape
    of nothing around it (BACKLOG #2632)."""
    return (step.demoted_from or step.kind) if isinstance(step, Control) else ""


# How deep the ``<List>`` tree may nest. The walk is mutually recursive (list → statement → list), so
# an untrusted export nesting thousands of elements would otherwise exhaust the interpreter stack and
# surface as a RecursionError traceback instead of a clean, reported error (CLAUDE.md §6/§8). Real
# packages nest a handful of levels; 100 is far past any plausible hand-authored action-list.
#
# This bounds DEPTH only, not the WIDTH of one branch list, and width has its own bound the fix for the
# earlier recursion-on-width defect moved rather than removed: ``generate_module`` renders one ``elif
# False:`` per sibling branch (see the ``If``/``ChooseFrom`` renderer below) into the generated module's
# source text, and past roughly 5,950 to 5,960 siblings CPython's own parser raises ``MemoryError:
# Parser stack overflowed``. Two independent instruments put the edge in that band: a bisect over the
# real generator and a bisect over synthetic source, landing one apart, the difference explained by how
# much nesting frames the branch list. Treat it as a band and not a constant -- it moves with nesting
# depth, and it belongs to the CPython build rather than to this module, so never assert an exact width.
#
# The accept-and-drop this used to describe is FIXED: ``import_corepoint`` now compiles every generated
# module before writing it (:func:`_verify_compilable`), so crossing the wall is a reported
# ``CorepointImportError`` and a non-zero exit instead of a bad file written under a success report.
# WHETHER TO BOUND BRANCH WIDTH WAS THE OPEN QUESTION, AND IT IS ANSWERED: DO NOT. The fear was that
# a limit low enough to stay clear of the wall would refuse a legitimate long ``ElseIf`` chain. That
# is a claim about how wide a REAL export gets, which nobody had measured -- the wall was quoted
# precisely while the number that actually decides the question was assumed. Measured 2026-09-21
# against a real production Corepoint export (4.3 MB, roughly 500x the test fixture), walked with
# this module's own ``parse_package``: 206 branching constructs, WIDEST SIBLING CHAIN 5, median 2,
# the ten widest all between 3 and 5. Against a wall near 5,950 that is about three orders of
# magnitude of headroom, so a width bound would protect nothing and is not worth its risk.
#
# n=1: one export from one site, and it is the only real one that was available. The conclusion
# survives a site two orders of magnitude wider, but do not read 5 as a surveyed maximum -- it is one
# measurement, and a second export is what would upgrade it.
#
# The guard that DOES matter is the post-condition above, which is not a limit at all: it refuses
# nothing legitimate and fires only on source this module could not itself parse.
_MAX_NESTING = 100


def _parse_list(
    container: Element,
    subject: frozenset[str],
    held: frozenset[str],
    in_control: bool,
    depth: int = 0,
) -> list[Step]:
    """Parse the statement children of a ``<List>``/``<Actions>`` into ordered steps.

    A branch marker that follows a compatible construct as a *sibling* is adopted by it
    (:func:`_adopt_branch`); the more common in-body form is handled by :func:`_split_branches`
    when the construct is built."""
    if depth > _MAX_NESTING:
        raise CorepointImportError(
            f"export nests statements more than {_MAX_NESTING} levels deep — refusing to parse"
        )
    steps: list[Step] = []
    # Steps that run nothing (:func:`_runs_nothing`), written after the last step that does. They
    # wait here, outside ``steps``, until the next step that runs arrives. So ``steps[-1]`` is never
    # one of them (a switched-off construct that may own a branch, or a bare marker, is not), and
    # none of these comes between a construct and a branch written after it: not from a
    # wrapper beside the construct, not from one nested in another, not at the end of a body
    # flattened to this level. Seen as a step, it would orphan the branch (BACKLOG #2632, #2526,
    # #2685). It keeps its place in source order among the steps that are not adopted. So one
    # written between a construct and its branch renders after the whole chain, still at this
    # level: an ``if`` chain has no line between its arms where a step could stand, and none of
    # these runs anything, so where it sits changes no message.
    waiting: list[Step] = []
    # Whether every step in ``waiting`` is a label marker: kept as they arrive, so no adoption
    # walks ``waiting`` again.
    hollow = True
    for child in container:
        tag = _local(child.tag).lower()
        produced: list[Step]
        if tag in _LIST_TAGS:
            # A doubly-wrapped list: flatten rather than lose the statements. A statement the rule
            # finds in the wrapper's own ``@Data`` is marked where the wrapper sits, ahead of the
            # statements it holds (:func:`_label_marker`).
            produced = [
                *_label_marker(child),
                *_parse_list(child, subject, held, in_control, depth + 1),
            ]
            if _is_disabled(child):
                # Flattened all the same, so every step lands where it would with the wrapper live,
                # but for one rule: a marked step runs nothing (:func:`_runs_nothing`). Each is
                # marked, and :func:`_switch_off` renders it commented out (BACKLOG #2526).
                off = _SwitchedOff(_local(child.tag), _disabled_label(child))
                produced = [_mark_off(step, off) for step in produced]
        else:
            # EVERY other child is a statement position and goes through _parse_statement — including
            # a tag this layer does not model, which comes back as an "unknown" marker plus its parsed
            # subtree. Skipping unmodelled tags here (as an earlier cut did, citing the <Connection>/
            # <Codeset>/<DataPoint> package subtrees) dropped whole subtrees silently: those subtrees
            # are children of <Package>, NEVER of a <List>, so the tolerance was applied exactly where
            # statements live and a <Switch> — or a <Lines> typo — vanished with its body. Untrusted
            # input is still never a crash.
            produced = _parse_statement(child, subject, held, in_control, depth + 1)
            if _adopt_branch(steps, produced, hollow=hollow):
                continue
        for step in produced:
            if _runs_nothing(step):
                waiting.append(step)
                hollow = hollow and isinstance(step, LabelMarker)
            else:
                steps.extend(waiting)
                waiting.clear()
                hollow = True
                steps.append(step)
    return [*steps, *waiting]


def _adopt_branch(steps: list[Step], produced: list[Step], *, hollow: bool) -> bool:
    """Attach ``produced`` to the construct written before it, when ``produced`` is one branch
    marker that construct continues. Says whether it did. THE one adoption rule.

    It reads ``steps[-1]`` alone. :func:`_parse_list` keeps every step that runs nothing out of
    that position, a :class:`LabelMarker` among them, and says in ``hollow`` whether those it
    kept out since the last step that runs are all label markers. A marker
    never changes which branch is adopted: the answer is the one this list gives with every
    marker taken out of it. Any other such step is skipped only for a branch that carries its
    own body, and holds no branch of its own. A branch adopted across one is marked
    (:attr:`Control.adopted_across`): main orphaned it, so it still counts unmapped. Across one,
    the rest is adopted as it was before, across label markers alone (BACKLOG #2685):

    * A bare marker (:func:`_opens_a_branch`): in a construct's own list the steps after it are
      its branch, and adopting it onto a nested construct would leave them in the enclosing
      body, where they run.
    * A branch holding branches of its own, from a bare marker in its own list. It stays the
      orphan main left: its branches render dead either way (:func:`_lift_branch_branches`), and
      no rule here needs it adopted.
    * A ``Catch``. Adopted, it would give the ``Try`` an ``except`` that catches a raise and runs
      the steps after the ``try``, where main's orphaned ``Catch`` left the ``try`` re-raising.
      An orphan is dead, and the ``try`` still re-raises."""
    if len(produced) != 1 or not steps:
        return False
    branch, previous = produced[0], steps[-1]
    if not (
        isinstance(branch, Control)
        and branch.kind in _BRANCH_PARENT
        and isinstance(previous, Control)
        and previous.kind == _BRANCH_PARENT[branch.kind]
    ):
        return False
    if not hollow:
        if _opens_a_branch(branch) or branch.branches or branch.kind == "except":
            return False
        # Main orphaned it here and ran its body live. A dead arm here, still counted unmapped,
        # as main counted it. A refused send in that body still stops the handler, at the end of
        # the chain (:func:`_kept_refusal`, ADR 0086 (c.2)).
        branch = replace(branch, adopted_across=True)
    steps[-1] = replace(previous, branches=(*previous.branches, branch))
    return True


def _runs_nothing(step: Step) -> bool:
    """Whether ``step`` renders as comment lines alone and changes no control flow, so it is no
    position a sibling branch is adopted from (:func:`_parse_list`). At least these are:

    * a :class:`LabelMarker`, which is no statement position of the export (BACKLOG #2632);
    * a ``@Disabled`` element, which never runs. Not one that holds an ``If``, a ``Try`` or a
      ``ChooseFrom``: a branch written after it may continue that construct, and must not pass
      to an earlier one;
    * a step written in a ``@Disabled`` ``<List>``/``<Actions>`` wrapper, which renders
      commented out (:func:`_switch_off`, BACKLOG #2526), on the same terms. Nor a bare branch
      marker: with the wrapper flattened it stands where it stood live, and opens its branch;
    * a ``<Line>`` holding no statement (:class:`_NoStatement`), and the ``@Comment`` beside it;
    * a ``MsgLog``, which maps to no vocabulary helper, so it is always a TODO;
    * a ``<Block>`` label over nothing but such steps, an empty one among them. The test reads
      each step in its body, not whether it has one, so a label marker in it decides nothing,
      as a marker never does.

    Each used to orphan a branch written after it, and an orphan's body rendered live, so its
    send was made for every message (BACKLOG #2685). A step that runs, such as a field write, a
    send or an unmapped verb, still stands between a construct and its branch: an ``if`` chain
    has no place for it, so the branch stays an orphan and fails closed in the render."""
    if isinstance(step, LabelMarker | _NoStatement):
        return True
    if step.off is not None or isinstance(step, Control) and step.kind == "disabled":
        # Never runs. A disabled Control is never a bare marker, so one test serves both.
        return not (_holds_a_chain(step) or _opens_a_branch(step))
    if isinstance(step, Action):
        return False
    if isinstance(step, UnmappedAction):
        return step.source_class.lower() == "msglog"
    # A label demoted from a call keeps the shape the call had (:func:`_structural_kind`).
    return step.kind == "block" and not step.demoted_from and all(map(_runs_nothing, step.body))


def _holds_a_chain(step: Step) -> bool:
    """Whether ``step``, or any step under it, is a construct a sibling branch may continue. A
    disabled step is read as the kind it would have rendered as live."""
    if not isinstance(step, Control):
        return False
    kind = step.disabled_kind if step.kind == "disabled" else step.kind
    return kind in _CHAIN_KINDS or any(map(_holds_a_chain, (*step.body, *step.branches)))


def _container_steps(
    elem: Element,
    subject: frozenset[str],
    held: frozenset[str],
    in_control: bool,
    depth: int = 0,
) -> list[Step]:
    """The nested body of ``elem``, in document order — every child, whatever shape it takes.

    :func:`_parse_list` already flattens a live ``<List>``/``<Actions>`` wrapper, so walking ``elem`` itself
    covers BOTH forms (the usual wrapped body and a direct statement child) *and* keeps a statement that
    is a **sibling** of the wrapper. Returning only the wrapper's children — as an earlier cut did the
    moment any wrapper existed — silently discarded those siblings, including an ``Else`` marker and its
    whole branch body."""
    return _parse_list(elem, subject, held, in_control, depth + 1)


def _parse_statement(
    elem: Element,
    subject: frozenset[str],
    held: frozenset[str],
    in_control: bool,
    depth: int = 0,
) -> list[Step]:
    """Parse one statement element into zero or more steps (a list, so a leaf can carry a body)."""
    tag = _local(elem.tag)
    data = _attr(elem, "Data")
    statement = strip_markup(data)
    note = strip_markup(_attr(elem, "Comment"))
    # The role layer is the primary reading; the flat tokenizer stays the fallback (the superseded
    # synthetic model), for a write or a send only where :func:`_unread_markup` allows it.
    roles = parse_roles(data)
    flat_verb, operands = _split_verb(statement)
    # Unspanned runs and ``detail`` spans are NOT inert decoration: measured against the export they
    # carry comparison operators (``=``/``<>``/``contains``) and mode flags ("replace all", "interpret
    # escapes"). A mapping may only fire when the statement's connectives fall inside that verb's known
    # set and it carries no qualifier — otherwise the emitted call would silently lose an operator.
    connectives = tuple(t.text for t in roles if t.role == "text" and t.text)
    qualified = any(t.role == "detail" for t in roles)
    verb = _statement_verb(roles, flat_verb)
    role_operands = _operands_from_roles(roles) if roles else ()

    source = _source_label(tag, verb)
    kind = _statement_kind(tag, verb)

    # A construct NESTS its body under a placeholder condition; a ``<Block>``/``<Call>`` is a label
    # whose body stays at the same indentation, so it does not deepen control scope.
    body = _container_steps(elem, subject, held, in_control or kind in _NESTING_KINDS, depth)

    if _is_disabled(elem):
        return [_disabled_step(elem, source, body, kind or "")]

    # A statement written anywhere but on a ``<Line>`` is marked and counted, and never emitted as
    # a write or a delivery: whether Corepoint runs it there is not known. A send in a Block's
    # or a Call's ``@Data`` is refused.
    marker = _label_marker(elem)

    if tag.lower() not in _STATEMENT_TAGS:
        # An element in a statement position whose tag this layer does not model. Reported and counted,
        # with its parsed subtree inlined beneath the marker — never dropped (count-and-log). The marker
        # says the element's SCOPE was lost, because an unmodelled construct may well have been
        # conditional: inlining its body is the honest, visible degradation, guessing the scope is not.
        # It is one counted marker already, so a statement it carries is named in that marker rather
        # than counted a second time beside it.
        detail = marker[0].detail if marker else statement or note
        return [Control("unknown", tag, detail, body=tuple(body))]

    if marker and kind == "call":
        # A statement in a Call's ``@Data``. The Call names no list to inline, so it is no call
        # and does not count as mapped: the marker stands for the statement, under a plain label.
        # The label keeps the SHAPE the element had, and remembers its kind for the branch-group
        # test. (A send off a ``<Line>`` is not demoted. It is refused, in the send arm below.)
        return [Control("block", tag, statement, body=(*marker, *body), demoted_from="call")]

    if not data and any(_structural_kind(s) == kind for s in body):
        # A **branch-group wrapper**: the validated export writes ``<If>``/``<Try>`` with no ``@Data``
        # at all, holding one child per branch (``<Line Data="If (…)">``, ``<Line Data="Else">``,
        # ``<Line Data="Catch">``) that each carry their OWN condition and their OWN body. Emitting a
        # construct for the wrapper too produced a second, condition-less ``if False:`` around an
        # already-complete chain — 757 of them, every one counted as a mapped step it never was.
        #
        # The test is that the body ALREADY contains the same construct, not merely that the element
        # has no ``@Data``: an exporter that puts the condition on the container and the statements
        # directly beneath it (the shape the synthetic fixture models) has no inner construct to
        # inherit, and passing that through would delete the try/except or the if entirely.
        return list(body)

    if kind is None:
        mapped: Action | UnmappedAction
        if roles and verb:
            role_mapped = _map_roles(
                verb,
                role_operands,
                subject,
                connectives=connectives,
                qualified=qualified,
                in_control=in_control,
            )
            mapped = (
                role_mapped if role_mapped is not None else _decline(verb, role_operands, subject)
            )
        elif statement:
            mapped = _map_statement(verb, operands, statement)
            if isinstance(mapped, Action) and _unread_markup(data, roles):
                # The flat reading has no handle gate and no write gates, so in markup the role
                # layer does not read a write to another handle would land on msg (BACKLOG #5556).
                # Only a write it would emit is declined: a marker it already gives stays as it is.
                mapped = UnmappedAction(verb, f"{_UNREAD_MARKUP_WHY}: {statement}")
        else:
            # No statement at all — reported rather than skipped, because a silently-ignored element is
            # exactly the accept-and-drop this importer refuses (count-and-log).
            mapped = _NoStatement(tag, f"<{tag}> carries no statement to translate")
        # An operator's ``@Comment`` — and the ``description``/``comment`` prose the role layer lifts
        # OUT of the statement — is preserved beside the step it annotates, never dropped.
        prose = note or _role_prose(roles)
        lead: list[Step] = [Control("block", "Comment", prose)] if prose else []
        return [*lead, mapped, *body]

    if kind == "send":
        # ``*body`` matters: a ``MsgSend`` element that carries a nested list would otherwise lose it
        # (the break/exit path below always kept its body — this one silently did not).
        args = _role_send_args(role_operands) if roles else _send_args(operands)
        if tag.lower() != "line":
            # A ``MsgSend`` in a Block's or a Call's ``@Data``. It may never have run, so it is
            # never a delivery. It is no comment either: it is a send, refused, in the form main
            # gives a refused send and at the same place, with its body after it. So its
            # destination stays declared, it selects the handler's closing ``return`` as main's
            # send does, a ``try`` around it re-raises, and it counts unmapped once. The refusal
            # stands in for the marker, so the statement is not counted a second time beside it.
            # The test is the element, not the marker: this send must be refused even if a
            # later verb table left :func:`_label_statement` not naming it. That protects the
            # send alone. The scan asks that rule, so the list's handles still depend on it.
            refusal = _LABEL_SEND_REFUSAL
        elif roles:
            refusal = _send_refusal(role_operands, held)
        elif _unread_markup(data, roles):
            # Its handle is unknown, so it is refused as a role-parsed send of an unknown handle
            # is, and not rendered by the flat reading, which has no handle gate (BACKLOG #5556).
            refusal = _UNREAD_MARKUP_SEND_REFUSAL
        else:
            # Not unread markup, so the flat reading: renders as before (ADR 0086 §2(b″)).
            refusal = ""
        return [Control("send", source, statement, args=args, refusal=refusal), *body]
    if kind in ("break", "exit"):
        return [Control(kind, source, statement), *body]
    if kind in ("block", "call"):
        # A ``<Block>`` is a section LABEL, not an action, and a ``<Call>``'s target list is inlined:
        # both emit a comment plus their body at the SAME indentation — never a step of their own.
        return [Control(kind, source, statement or note or tag, body=(*marker, *body))]

    inner, branches = _split_branches(body)
    detail = _strip_leading_verb(statement, verb)
    return [*marker, Control(kind, source, detail, body=inner, branches=branches)]


def _disabled_step(elem: Element, source: str, body: list[Step], kind: str) -> Control:
    """The one node a ``@Disabled`` statement becomes.

    Preserved in full as commented-out pseudo-source: the subtree is parsed, so it is visible and
    counted, but it is never emitted as live code. ``kind`` is what it would have rendered as."""
    return Control("disabled", source, _disabled_label(elem), body=tuple(body), disabled_kind=kind)


def _disabled_label(elem: Element) -> str:
    """The label a ``@Disabled`` element's comment shows: its statement, else its comment, else
    its tag. A statement and a ``<List>``/``<Actions>`` wrapper share it (BACKLOG #2526)."""
    label = strip_markup(_attr(elem, "Data")) or strip_markup(_attr(elem, "Comment"))
    return label or _local(elem.tag)


def _mark_off(step: Step, off: _SwitchedOff) -> Step:
    """``step`` and everything under it marked as written in the ``@Disabled`` wrapper ``off``.

    A wrapper inside another is marked again by the outer one, so a step names the outermost."""
    if isinstance(step, Control):
        return _mark_off_control(step, off)
    return replace(step, off=off)


def _mark_off_control(ctrl: Control, off: _SwitchedOff) -> Control:
    """:func:`_mark_off` for a construct, whose branches stay constructs."""
    return replace(
        ctrl,
        off=off,
        body=tuple(_mark_off(step, off) for step in ctrl.body),
        branches=tuple(_mark_off_control(branch, off) for branch in ctrl.branches),
    )


def _switch_off(steps: Iterable[Step]) -> tuple[Step, ...]:
    """``steps`` with everything written in a ``@Disabled`` wrapper switched off (BACKLOG #2526).

    The parse put every step where it would stand with the wrapper live (:class:`_SwitchedOff`).
    This runs once that placement is done, so it decides no placement; it only switches off what
    the operator switched off:

    * Each run of steps from one wrapper becomes ONE ``"disabled"`` step, commented out and
      counted disabled. Its contents never run, and a send in it names no destination.
    * A branch whose marker is in such a wrapper fails closed. The marker no longer opens its
      branch, and the steps it took render under an orphan's dead placeholder, after the
      construct, counted unmapped (:func:`_closed`). A ``Try`` whose ``Catch`` is switched off
      closes every ``Catch`` after it too: left in place, a later one would catch what the first
      caught, where it never ran. A branch with nothing live under it is just a disabled step.
    * A live branch adopted by a construct switched off fails closed the same way.

    A step placed outside a switched-off branch stays where the parse placed it, and every live
    step this moves goes under a dead placeholder. ADR 0086 §2(c.2) lists the limits that remain."""
    placed: list[Step] = []
    for step in steps:
        if isinstance(step, Control) and step.kind != "disabled":
            ctrl, after = _switch_off_control(step)
            placed.extend((ctrl, *after))
        else:
            placed.append(step)
    out: list[Step] = []
    for wrapper, run in groupby(placed, key=lambda step: step.off):
        if wrapper is None:
            out.extend(run)
        else:
            out.append(Control("disabled", wrapper.source, wrapper.label, body=tuple(run)))
    return tuple(out)


def _switch_off_control(ctrl: Control, *, rendered: bool = True) -> tuple[Control, list[Step]]:
    """``ctrl`` with what was switched off taken out of the code, and the steps to place after
    it: each branch that fails closed (:func:`_switch_off`). The one closing rule.

    A switched-off ``ctrl`` keeps its own content, which renders commented out with it; a branch
    adopted from outside its wrapper has no construct left to continue. A branch lifted out of a
    loop is marked so: a ``LoopExit`` in it no longer names a loop around it.

    ``rendered`` says whether main rendered the branches of ``ctrl``. It rendered none of a
    branch's own. Of a construct's, it ran only those it inlined live: a stray, and one adopted
    here across a step it orphaned at. Each other was a dead arm on main, closed here or not, so
    it is marked :attr:`Control.never_ran`."""
    kept: list[Control] = []
    after: list[Step] = []
    closing = catch_off = ""
    for branch in ctrl.branches:
        ran = rendered and _main_inlined(ctrl, branch)
        if ctrl.off is not None:
            if branch.off is not None:
                kept.append(branch)
            else:
                why = f"its {ctrl.source_verb} is in a @Disabled {ctrl.off.source}"
                after.extend(_closed(branch, why, ran=ran))
        elif branch.off is not None:
            why = f"its marker is in a @Disabled {branch.off.source}"
            after.extend(_closed(branch, why, ran=ran))
            if ctrl.kind == "try" and _renders_as_branch(ctrl.kind, branch.kind) and not closing:
                closing = (
                    f"a {branch.source_verb} before it on this {ctrl.source_verb} is in a "
                    f"@Disabled {branch.off.source}"
                )
                # Main's first Catch caught every raise in the body. With none before this one, a
                # plain re-raise would reach an enclosing Catch main never ran on that path.
                if not any(_renders_as_branch(ctrl.kind, b.kind) for b in kept):
                    catch_off = f"its {branch.source_verb} is in a @Disabled {branch.off.source}"
        elif closing:
            after.extend(_closed(branch, closing, ran=ran))
        else:
            live, nested = _switch_off_control(branch, rendered=False)
            kept.append(replace(live, never_ran=not ran))
            after.extend(nested)
    if ctrl.kind in _LOOP_KINDS:
        after = [replace(s, out_of_loop=True) if isinstance(s, Control) else s for s in after]
    body = ctrl.body if ctrl.off is not None else _switch_off(ctrl.body)
    return replace(ctrl, body=body, branches=tuple(kept), catch_off=catch_off), after


def _closed(branch: Control, why: str, *, ran: bool) -> list[Step]:
    """``branch`` taken off its construct: an orphan that never runs, its marker counted unmapped
    and ``why`` leading its label, then whatever fails closed under it. A switched-off branch
    with nothing live anywhere under it is just a disabled step. ``ran`` says whether main ran
    its body live (:attr:`Control.never_ran`)."""
    if _wholly_off(branch):
        return [branch]
    detail = _led_by(why, branch.detail)
    orphan = replace(branch, off=None, detail=detail, never_ran=not ran)
    orphan, after = _switch_off_control(orphan, rendered=False)
    return [orphan, *after]


def _lift_branch_branches(steps: tuple[Step, ...]) -> tuple[Step, ...]:
    """``steps`` with every branch of a branch made an orphan at the end of that branch's body.

    A branch marker written bare in a branch's own list opens a branch of that branch
    (:func:`_split_branches`). No chain renders one, and the count and :func:`_has_inline_send`
    never read one, but the send walk did: a send in it made the handler's closing
    ``return Send(...)``, which delivers for every message. Moved into the body it was written
    in, it is an orphan like any other: dead under its placeholder, counted unmapped, its send
    inline. So every walk of the tree reads the one tree the render emits. Run once placement and
    :func:`_switch_off` are done, so it moves no step into or out of a branch. A ``@Disabled``
    subtree is lifted too: its commented-out preview renders a branch's body, never its branches,
    so a branch of a branch there would vanish from the preview."""
    return tuple(_lift_control(step) if isinstance(step, Control) else step for step in steps)


def _lift_control(ctrl: Control) -> Control:
    """:func:`_lift_branch_branches` for one construct and each branch it continues."""
    branches = []
    for branch in ctrl.branches:
        why = f"a branch of the {branch.source_verb} it is written in, which no construct continues"
        lifted = (replace(b, detail=_led_by(why, b.detail)) for b in branch.branches)
        body = _lift_branch_branches((*branch.body, *lifted))
        branches.append(replace(branch, body=body, branches=()))
    return replace(ctrl, body=_lift_branch_branches(ctrl.body), branches=tuple(branches))


def _led_by(why: str, detail: str) -> str:
    """``detail`` with ``why`` leading it, the form a marker's comment gives a reason."""
    return f"{why}; {detail}" if detail else why


def _wholly_off(step: Step) -> bool:
    """Whether ``step`` and every step under it were written in a ``@Disabled`` wrapper. A live
    branch adopted by a switched-off construct deep in its body is not."""
    if step.off is None:
        return False
    return not isinstance(step, Control) or all(map(_wholly_off, (*step.body, *step.branches)))


def _statement_verb(roles: tuple[RoleToken, ...], flat_verb: str) -> str:
    """A statement's verb. Shared by :func:`_parse_statement` and :func:`_message_handles`, so the
    scan that judges sends and the parse that renders them agree on which statements are sends.

    Prefer the role layer's verb, but keep the flat reading as a NAMING fallback: a handful of verbs
    are not styled as a ``keyword`` span at all, and letting those collapse into "<unparsed>" would
    throw away the one thing that makes a TODO triageable — which verb it was."""
    return (_role_verb(roles) or flat_verb) if roles else flat_verb


def _statement_kind(tag: str, verb: str) -> str | None:
    """The control kind a statement element renders as, or ``None`` for a transform statement."""
    kind = _CONTAINER_KIND_BY_TAG.get(tag.lower())
    if kind is None:
        # A ``<Line>``: control flow is carried by the verb, everything else is a transform statement.
        return _KIND_BY_VERB.get(verb.lower())
    if kind in ("block", "call") and verb.lower() in _KIND_BY_VERB:
        # ``<Call Data="ActionListCall …">`` — the verb is the more specific truth.
        return _KIND_BY_VERB[verb.lower()]
    return kind


def _label_statement(elem: Element) -> str:
    """The verb of a statement ``elem`` carries in ``@Data`` though it is not a ``<Line>``, or ``""``
    (BACKLOG #2632).

    THE one rule, asked by the render (:func:`_label_marker`) and by :func:`_message_handles` alike,
    so the two cannot disagree on it (ADR 0086 has the history). The ``@Data`` of a container is its
    label or its condition, an unmodelled element's is unknown, and a ``<List>`` wrapper's is never
    rendered at all. It is a statement there when the element does not render the verb itself, and:

    * the verb is in :data:`_STATEMENT_VERBS`, in any case, with or without markup; or
    * the element is a ``<Block>`` or a list wrapper and its ``@Data`` LEADS with a verb the
      exporter styled as a ``keyword``. Neither has a verb of its own, so a leading keyword is
      evidence. A construct or a ``<Call>`` leads with its own keyword, and an unmodelled element
      may, so only the table counts for those.

    A container renders a control verb itself: its own construct, a call, an exit, a ``LoopExit``.
    A ``MsgSend`` is the exception. It would deliver a message, so in a Block's or a Call's
    ``@Data`` it is a statement too. (A ``LoopExit`` there still renders its ``break``, which
    only ever sits in a loop that is itself a dead placeholder.)

    The verb is read as a ``<Line>``'s is: the first ``keyword`` span, or with none, the first
    word. So a listed verb after other unstyled words still reads as a label, and so does an
    unlisted verb with no leading ``keyword`` span."""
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
            return ""  # the container renders this verb itself, and never as a delivery
    leads = next((token for token in roles if token.role not in _PROSE_ROLES), None)
    bare = kind == "block" or tag in _LIST_TAGS  # an element with no verb of its own
    styled = bare and leads is not None and leads.role == "keyword" and _role_verb(roles)
    return verb if lowered in _STATEMENT_VERBS or styled else ""


def _label_marker(elem: Element) -> list[LabelMarker]:
    """The counted TODO for a statement :func:`_label_statement` finds on ``elem``, or ``[]``.

    The statement rides in the marker, after the reason, because a ``<Try>`` and a ``<List>`` wrapper
    print their ``@Data`` nowhere else. It reaches the module only through :func:`_comment_text`,
    which cuts the two at 200 characters together. Under a ``@Disabled`` ancestor the preview shows
    only the verb, as it does for any unmapped step."""
    carried = _label_statement(elem)
    if not carried:
        return []
    statement = strip_markup(_attr(elem, "Data"))
    return [LabelMarker(carried, f"{_LABEL_STATEMENT_WHY}: {statement}")]


def _source_label(tag: str, verb: str) -> str:
    """The provenance name a step reports: the control verb when there is one, else the element tag.

    A ``<Block Data="Patient identity">`` has no verb at all — its ``@Data`` is prose — so the label
    must fall back to the tag rather than mistake the first word of a section title for a verb."""
    if verb and verb.lower() in _KIND_BY_VERB:
        return verb
    if tag.lower() == "line":
        return verb or tag
    return tag


def _strip_leading_verb(statement: str, verb: str) -> str:
    """Drop the leading control verb so ``detail`` carries only the condition/operands."""
    if verb and statement[: len(verb)].lower() == verb.lower():
        return statement[len(verb) :].strip()
    return statement


def _send_args(operands: list[str]) -> tuple[str, ...]:
    """The rendered destination-name literal for a ``MsgSend``, or ``()`` when none is recoverable.

    Sanitized at recovery, in one place, so the SAME safe name is used as the connection id, as the
    ``Send`` target, and as the placeholder endpoint's directory leaf — an untrusted export naming a
    destination ``../../etc`` must not put a traversal path into the generated wiring."""
    for token in operands:
        name = _option(token) or _string_literal(token)
        if name:
            return (_lit(_connection_name(_sanitize(name))),)
    return ()


# --- step 2: handle locals, in a fully understood list only (BACKLOG #313, ADR 0086) --------------
#
# Six review rounds of step 2 each built a list in which the previous repair failed open: the handler
# sent a message Corepoint never sent. Every repair taught the flow one more construct or spelling,
# and the next round found the next one. So step 2 no longer reasons about constructs at all. Before a
# list renders, the gate below decides ONCE whether the whole list is fully understood: every element
# at every depth is on this allow-list, and each statement's ``@Data`` is exactly the canonical
# rendering of its verb's one shape, character for character. Only such a list binds locals. Any other
# list takes the step 1 path untouched, so its output is step 1's byte for byte. When in doubt, a list
# is not understood: that costs a hand-finish, as under step 1, and never a wrong delivery.

#: The statements the gate reads, each as ONE token sequence after its verb, which must be the first
#: token and a ``keyword`` span spelled exactly so. ``H`` is a message-handle span, ``/`` a path span
#: holding only ``/``, ``F`` a path span naming a writable HL7 field, ``L`` a quoted literal span, and
#: any other entry that exact word, unstyled. The tokens are joined by one space, except that a path
#: span follows its handle span directly (see :func:`_canonical`).
_UNDERSTOOD: dict[str, tuple[str, ...]] = {
    "MsgTreeCopy": ("H", "/", "to", "H", "/"),
    "MsgCreate": ("H", "as", "L", "version", "L"),
    "ItemCopy": ("L", "to", "H", "F"),
    "ItemClear": ("H", "F"),
    "ItemAppend": ("L", "to", "H", "F"),
    "MsgLog": ("H",),
    "MsgSend": ("H", "to", "connection", "L"),
}
_HANDLE_CLASSES = frozenset({"input-handle", "other-handle"})
# One token of an understood ``@Data``: a span holding plain text (no nesting, no entity, no attribute
# but its class), or an unstyled run. :func:`_canonical` then pins the spelling of the whole value.
_STRICT_TOKEN = re.compile(r"<span class='([a-z-]+)'>([^<>&]*)</span>|([^<>&]+)")
# A written value: printable ASCII with no HL7 delimiter or escape character, so the value is one
# field's text in every reading (``Message.set`` would split or escape anything else).
_VALUE = re.compile(r"[ !#-%'-;=?-\[\]_-{}]*", re.ASCII)
# ASCII only, short, and no ``/``, so a handle has one spelling, one reading and a safe local name.
_HANDLE_NAME = re.compile(r"%[A-Za-z][A-Za-z0-9_]{0,39}", re.ASCII)
# ``/PID-5`` or ``/PID-5-1``: a field or a component, never a tree node, a segment, a ``(...)``
# annotation (it may carry a mode or a repetition) or the dotted form no export is known to write.
_FIELD_PATH = re.compile(r"/[A-Z][A-Z0-9]{2}(?:-[1-9][0-9]*){1,3}", re.ASCII)
# The ``@Disabled`` values read as disabled with confidence. Any other value closes the gate.
_DISABLED_SURE = frozenset({"1", "true", "yes"})
# The message-type and version a ``MsgCreate`` must name to build a valid MSH. Only the caret form of
# the type is read: ``ADT_A01`` is also how HL7 spells a message STRUCTURE (MSH-9.3).
_MESSAGE_TYPE = re.compile(r"([A-Z0-9]{3})\^([A-Z0-9]{3})(?:\^([A-Z0-9_]{3,7}))?")
_HL7_VERSION = re.compile(r"2\.[1-9](?:\.[1-9])?")
_NOT_A_LETTER = re.compile(r"[^a-z]+")


def _letters(text: str) -> str:
    """The letters ``a`` to ``z`` of ``text`` once it is lower-cased, with everything else dropped."""
    return _NOT_A_LETTER.sub("", text.lower())


# What step 1 reads as a call, taken from its own tables: the tags (``call``) and the verbs
# (``actionlistcall``), each verb as its letters. Used only by the package-wide call check.
_CALL_TAGS = frozenset(tag for tag, kind in _CONTAINER_KIND_BY_TAG.items() if kind == "call")
_CALL_WORDS = tuple(_letters(verb) for verb, kind in _KIND_BY_VERB.items() if kind == "call")


@dataclass(frozen=True)
class _Statement:
    """One statement the gate read: its verb, each handle with whether it is styled as the input,
    the field a write addresses, its literals, a ``MsgCreate``'s skeleton, and the plain text."""

    verb: str
    handles: tuple[tuple[str, bool], ...]
    path: str
    literals: tuple[str, ...]
    skeleton: str
    text: str


@dataclass(frozen=True)
class _Understood:
    """One element of a fully understood list: a statement line, or a ``<Block>`` (``statement`` is
    ``None``) with its body. ``disabled`` marks a surely ``@Disabled`` element."""

    elem: Element
    statement: _Statement | None
    body: tuple[_Understood, ...]
    disabled: bool


def _understood_list(
    action_list: Element, parents: dict[Element, Element]
) -> tuple[str, tuple[_Understood, ...]] | None:
    """``(input handle, elements)`` when the whole list is fully understood, else ``None``.

    The list's own tag is exactly ``ActionList``, every element enclosing it is a ``<Package>``, and
    the list and each of those carry only ``Name`` and ``Desc``. Beyond each element's
    own shape (see :func:`_understood_body`), the list as a whole must name its handles
    unambiguously: no two spellings that differ only in case (whether Corepoint folds case is
    unverified), each handle styled the same way everywhere, at most one input handle, and no clone or
    ``MsgCreate`` into the input, which would replace ``msg``."""
    if action_list.tag != "ActionList":
        return None
    node: Element | None = action_list
    while node is not None:
        if not set(node.attrib) <= {"Name", "Desc"}:
            return None
        node = parents.get(node)
        if node is not None and node.tag != "Package":
            return None
    if (action_list.text or "").strip():
        return None
    body = _understood_body(action_list, 0)
    if body is None:
        return None
    styles: dict[str, set[bool]] = {}
    written: set[str] = set()
    stack = list(body)
    while stack:
        item = stack.pop()
        stack.extend(item.body)
        if item.statement is None:
            continue
        for handle, is_input in item.statement.handles:
            styles.setdefault(handle, set()).add(is_input)
        if item.statement.verb in ("MsgTreeCopy", "MsgCreate"):
            written.add(item.statement.handles[-1][0])
    inputs = [handle for handle, style in styles.items() if True in style]
    if (
        len({handle.lower() for handle in styles}) != len(styles)
        or any(len(style) > 1 for style in styles.values())
        or len(inputs) > 1
        or written & set(inputs)
    ):
        return None
    return (inputs[0] if inputs else ""), body


def _understood_body(container: Element, depth: int) -> tuple[_Understood, ...] | None:
    """The elements under ``container`` when every one is understood, else ``None``.

    A ``<List>`` wrapper must carry no attribute and is flattened; every other child must be a
    ``<Line>`` holding one understood statement in ``@Data`` and nothing else, or a ``<Block>`` with
    no label whose body is understood too. A label is never read: whether Corepoint runs one that is a
    statement is not known, and no word list tells prose from a verb. Each may carry ``@Disabled`` only
    with a sure value. No element may hold text outside its attributes. Tags are matched exactly, so a
    namespaced or differently cased tag is not understood.

    The depth bound is a quarter of step 1's: the two count levels differently, and any list deeper
    than this takes the step 1 path, which refuses it there or renders it as step 1 does."""
    if depth > _MAX_NESTING // 4:
        return None
    found: list[_Understood] = []
    for child in container:
        if (child.tail or "").strip() or (child.text or "").strip():
            return None
        if child.tag == "List":
            inner = _understood_body(child, depth + 1) if not child.attrib else None
            if inner is None:
                return None
            found.extend(inner)
            continue
        attrs = dict(child.attrib)
        disabled = "Disabled" in attrs
        if disabled and attrs.pop("Disabled").lower() not in _DISABLED_SURE:
            return None
        data = attrs.pop("Data", "")
        if attrs:
            return None
        if child.tag == "Line" and not len(child):
            statement = _understood_statement(data)
            if statement is None:
                return None
            found.append(_Understood(child, statement, (), disabled))
        elif child.tag == "Block" and not data:
            inner = _understood_body(child, depth + 1)
            if inner is None:
                return None
            found.append(_Understood(child, None, inner, disabled))
        else:
            return None
    return tuple(found)


def _canonical(tokens: list[tuple[str, str]]) -> str:
    """The one spelling of a statement's tokens: single-quoted span classes, one space between
    tokens, and a path span directly after the handle span it addresses."""
    out: list[str] = []
    previous = ""
    for cls, text in tokens:
        if out:
            out.append("" if cls == "path" and previous in _HANDLE_CLASSES else " ")
        out.append(f"<span class='{cls}'>{text}</span>" if cls else text)
        previous = cls
    return "".join(out)


def _understood_statement(data: str) -> _Statement | None:
    """Read ``@Data`` in the one shape :data:`_UNDERSTOOD` gives its verb, or ``None``."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(data):
        token = _STRICT_TOKEN.match(data, pos)
        if token is None:
            return None
        if token.group(1) is not None:
            tokens.append((token.group(1), token.group(2)))
        else:
            tokens.extend(("", word) for word in token.group(3).split())
        pos = token.end()
    if not tokens or tokens[0][0] != "keyword" or _canonical(tokens) != data:
        return None
    verb = tokens[0][1]
    shape = _UNDERSTOOD.get(verb)
    if shape is None or len(tokens) != len(shape) + 1:
        return None
    handles: list[tuple[str, bool]] = []
    literals: list[str] = []
    path: str | None = ""
    for want, (cls, text) in zip(shape, tokens[1:], strict=True):
        if want == "H":
            if cls not in _HANDLE_CLASSES or not _HANDLE_NAME.fullmatch(text):
                return None
            handles.append((text, cls == "input-handle"))
        elif want == "/":
            if cls != "path" or text != "/":
                return None
        elif want == "F":
            path = _corepoint_path(text) if cls == "path" and _FIELD_PATH.fullmatch(text) else None
            if not _writable(path):
                return None
        elif want == "L":
            if cls != "literal" or len(text) < 2 or text[0] != '"' or text[-1] != '"':
                return None
            if not _VALUE.fullmatch(text[1:-1]) and verb != "MsgCreate":
                return None
            literals.append(text[1:-1])
        elif cls or text != want:
            return None
    skeleton = ""
    if verb == "MsgCreate":
        skeleton = _skeleton(*literals)
        if not skeleton:
            return None
    if verb == "MsgSend" and not literals[0].strip():
        return None
    assert path is not None  # a write's path was checked by _writable above
    return _Statement(verb, tuple(handles), path, tuple(literals), skeleton, strip_markup(data))


def _skeleton(message_type: str, version: str) -> str:
    """The MSH a ``MsgCreate`` builds, or ``""`` when no valid MSH can be built.

    It carries the default encoding characters, the message type in MSH-9 and the version in MSH-12,
    and nothing else: every other header field is whatever the list itself writes. Built through
    :class:`Message` and encoded, never assembled by string slicing."""
    found = _MESSAGE_TYPE.fullmatch(message_type)
    if found is None or not _HL7_VERSION.fullmatch(version):
        return ""
    try:
        skeleton = Message.parse("MSH|^~\\&|")
        for index, part in enumerate(found.groups(), start=1):
            if part is not None:
                skeleton.set(f"MSH-9.{index}", part)
        skeleton.set("MSH-12", version)
    except ValueError:  # HL7PeekError included: a refusal, never a traceback
        return ""
    return skeleton.encode().rstrip("\r")


class _Binder:
    """Render a fully understood list in statement order, each handle holding its own local.

    The input handle is ``msg``. A clone of a handle that holds a local binds its destination to
    ``<local> = <source>.copy()``, a ``MsgCreate`` binds its handle to ``<local> =
    Message.parse(<skeleton>)``, a field write addresses the local of its handle, and a send of a
    handle that holds a local delivers it. A send of any other handle raises, as in step 1. The list
    is straight-line (the gate admits no construct), so no state ever has to be joined.

    A write to a handle after a send of it would change the message already sent, because a ``Send``
    holds the object, not a copy, unless ``[pipeline].snapshot_on_send`` is on (ADR 0104). So that
    write is a TODO. Any write this declines leaves its handle unknown from there, so a later send of
    it raises rather than deliver a message without the write."""

    def __init__(self, input_handle: str, subject: frozenset[str], held: frozenset[str]) -> None:
        # Step 1's reading of the list, used only to preview a disabled step exactly as step 1 does.
        self._preview = (subject, held)
        self._held: dict[str, str] = {input_handle: "msg"} if input_handle else {}
        self._sent: set[str] = set()
        self._built: set[str] = set()  # locals holding a MsgCreate skeleton: an MSH only

    def run(self, items: tuple[_Understood, ...]) -> tuple[Step, ...]:
        steps: list[Step] = []
        for item in items:
            if item.disabled:
                # Never runs, so it touches no handle: step 1 renders it as commented-out source.
                steps.extend(_parse_statement(item.elem, *self._preview, False))
            elif item.statement is None:
                steps.append(Control("block", "Block", "Block", body=self.run(item.body)))
            else:
                steps.append(self._statement(item.statement))
        return tuple(steps)

    def _statement(self, st: _Statement) -> Step:
        if st.verb == "MsgSend":
            return self._send(st)
        if st.verb == "MsgLog":
            return UnmappedAction(st.verb, "no v1 vocabulary mapping")
        if st.verb == "MsgCreate":
            return self._bind(st, f"Message.parse({_lit(st.skeleton)})", built=True)
        if st.verb == "MsgTreeCopy":
            source, dest = st.handles[0][0], st.handles[1][0]
            held = self._held.get(source)
            if held is None:
                self._held.pop(dest, None)
                return UnmappedAction(
                    st.verb,
                    f"copies {source}, which holds no message this import can identify here, "
                    f"over {dest}, which is unknown from here on",
                )
            return self._bind(st, f"{held}.copy()", built=held in self._built)
        return self._write(st)

    def _bind(self, st: _Statement, expression: str, *, built: bool) -> Control:
        handle = st.handles[-1][0]
        local = f"{handle[1:].lower()}_msg"  # unique: the gate refused a case collision
        self._held[handle] = local
        self._sent.discard(local)  # a fresh object: the one already sent is not this one
        if built:
            self._built.add(local)
        else:
            self._built.discard(local)
        kind = "create" if st.verb == "MsgCreate" else "clone"
        return Control(kind, st.verb, st.text, args=(local, expression))

    def _write(self, st: _Statement) -> Action | UnmappedAction:
        handle = st.handles[0][0]
        local = self._held.get(handle)
        why = ""
        if local is None:
            why = (
                f"addresses {handle}, which holds no message this import can identify at this "
                "point (cross-message)"
            )
        elif local in self._sent:
            why = (
                f"writes {handle} after a MsgSend of it, which would change the message already "
                "sent"
            )
        elif local in self._built and not st.path.startswith("MSH-"):
            why = (
                "writes a message MsgCreate built, whose skeleton has only an MSH segment, so the "
                "segment this write needs must be added by hand"
            )
        if why or local is None:
            self._held.pop(handle, None)
            return UnmappedAction(
                st.verb, f"{why}; {handle} is unknown from here on; intended target {st.path}"
            )
        value = "" if st.verb == "ItemClear" else st.literals[0]
        vocabulary = "append_to_field" if st.verb == "ItemAppend" else "set_field"
        return Action(st.verb, vocabulary, (_lit(st.path), _lit(value)), target=local)

    def _send(self, st: _Statement) -> Control:
        handle = st.handles[0][0]
        local = self._held.get(handle)
        args = (_lit(_connection_name(_sanitize(st.literals[0]))),)
        if local is None:
            refusal = (
                f"MsgSend delivers {handle}, which at this point holds no message this import can "
                "identify (it is not the input handle, nor bound by a clone or a MsgCreate before "
                f"this send); {_REFUSES_MSG}"
            )
            return Control("send", st.verb, st.text, args=args, refusal=refusal)
        self._sent.add(local)
        return Control("send", st.verb, st.text, args=args, message=local)


def _names_a_call(text: str) -> bool:
    """Whether the letters of any reading of ``text`` spell a call verb.

    Step 1 never reads a verb from the raw value. It reads it through :func:`strip_markup`, which
    removes tags and resolves character references: from a ``keyword`` span, read span by span
    (:func:`parse_roles`), or else from the head of the whole value. So ``ActionList&#67;all`` and
    ``ActionList<b></b>Call`` are both calls to step 1, and the two readings can differ from each
    other: after an unclosed ``&#x``, only the span still holds the verb.

    The gate therefore looks in all three texts, anywhere in each, and at their letters alone. Every
    verb step 1 can read is a run of letters in one of them, so this is true wherever step 1 reads a
    call. It is also true of text that only mentions a call, or marks one in another spelling, such
    as the ``action-list-call-pass`` span class. That closes the gate too, and every list in the
    package then renders as step 1 renders it, step 1's own gaps included (ADR 0086, the cost)."""
    readings = (text, strip_markup(text), *(token.text for token in parse_roles(text)))
    return any(word in _letters(reading) for reading in readings for word in _CALL_WORDS)


def _may_call(elem: Element) -> bool:
    """Whether ``elem`` may call a list: step 1 reads its tag as a call, or any string it holds names
    one. Every string is read, not only ``@Data``: the tag, each attribute's name and value, and the
    text in and after the element, which step 1 never reads."""
    strings = (elem.tag, *elem.attrib, *elem.attrib.values(), elem.text or "", elem.tail or "")
    return _local(elem.tag).lower() in _CALL_TAGS or any(map(_names_a_call, strings))


def _hardened_fromstring(text: str) -> Element:
    """THE XML parse surface of this module — ``defusedxml`` with every hardening flag ON.

    ``forbid_dtd`` / ``forbid_entities`` / ``forbid_external`` are all set, the same posture as
    :meth:`RawMessage.xml` and ``transports.soap._assert_well_formed_fragment`` (ASVS 1.5.3): a
    billion-laughs, an internal DTD, or an external-entity (``file://`` / ``http://``) payload
    **raises** rather than expanding or fetching. Isolated in one function so the parser-consistency
    corpus (``tests/test_xml_parser_consistency.py``) can drive this surface directly — a hostile
    document must be refused *here*, not merely rejected later by a structural check.

    Every failure becomes :class:`CorepointImportError`, because an export is untrusted data and the
    CLI must report it cleanly instead of raising an uncaught traceback."""
    try:
        return _xml_fromstring(  # type: ignore[no-any-return]
            # A Windows-authored export is routinely saved UTF-8-with-BOM, and a BOM decoded into the
            # string is not legal *before* the XML declaration — drop it rather than reject the file.
            text.lstrip("﻿"),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except ParseError as exc:
        raise CorepointImportError(f"export is not well-formed XML: {exc}") from exc
    except DefusedXmlException as exc:
        raise CorepointImportError(f"export carries a forbidden XML construct: {exc}") from exc


def parse_package(text: str, *, source_name: str = "package") -> tuple[Channel, ...]:
    """Parse a real Corepoint ``<Package>`` XML export into the intermediate channel model.

    One :class:`Channel` per package: every ``<ActionList>`` in the document becomes a
    :class:`Handler`, and the destinations are whatever the ``MsgSend`` statements name. The package's
    connection subtrees are **not** modelled, so the emitted endpoints are inert ``deployed=False``
    placeholders to hand-finish (see the module docstring).

    Hardened + defensive: the parse runs through ``defusedxml`` with ``forbid_dtd`` /
    ``forbid_entities`` / ``forbid_external`` all ON, so a billion-laughs or external-entity payload
    raises :class:`CorepointImportError` instead of expanding; malformed XML and a package with no
    ``<ActionList>`` do the same."""
    root = _hardened_fromstring(text)

    lists = [e for e in root.iter() if _local(e.tag).lower() == "actionlist"]
    if not lists:
        raise CorepointImportError(
            f"export root <{_local(root.tag)}> carries no <ActionList> to import"
        )

    package = _attr(root, "Name") or source_name
    ident = _sanitize(package)
    module_name = _connection_name(f"IB_{ident.upper()}")

    # ElementTree carries no parent link, so build one pass of child→parent up front: an <ActionList>
    # is switched off by @Disabled on ITSELF or on any element enclosing it (typically <Package>).
    parents = {child: parent for parent in root.iter() for child in parent}
    # A list another list may call runs when and as often as its caller runs it, which the router
    # cannot express: so in a package that may call any list, no list is fully understood.
    calls = any(map(_may_call, root.iter()))

    handlers: list[Handler] = []
    taken = set(_BOUND_NAMES)
    destinations: list[str] = []
    for i, action_list in enumerate(lists):
        raw_name = _attr(action_list, "Name") or f"transform_{i + 1}"
        # Lower-case BEFORE sanitizing so the keyword guard sees the final identifier ("Class" →
        # "class" → "class_"): the name is both the ``@handler`` id and the emitted ``def``.
        name = _unique_name(_def_name(raw_name, lower=True), taken)
        scope = _disabled_scope(action_list, parents)
        # The whole-list gate (BACKLOG #313 step 2, ADR 0086): decided ONCE, for the whole list. A
        # list it does not fully understand takes the step 1 path below untouched, so its output is
        # step 1's byte for byte; there is no partial binding.
        understood = _understood_list(action_list, parents) if scope is None and not calls else None
        subject, held = _message_handles(action_list)
        if understood is not None:
            steps = _Binder(understood[0], subject, held).run(understood[1])
        else:
            steps = _switch_off(_container_steps(action_list, subject, held, False))
        # On both paths, so no handler this builds holds a branch of a branch, which every walk
        # of the tree reads nowhere (:func:`_live_controls`).
        steps = _lift_branch_branches(steps)
        if scope is not None:
            # The whole list is switched off: wrap it in ONE disabled node so it is preserved as
            # commented-out pseudo-source, counted as disabled, and — because _collect_sends skips a
            # disabled subtree — names no destination and gets no live trailing Send.
            tag, label = scope
            steps = (Control("disabled", tag, label or raw_name, body=steps),)
        sends = _collect_sends(steps)
        for dest in sends:
            if dest not in destinations:
                destinations.append(dest)
        handlers.append(Handler(name, steps, sends, disabled=scope is not None))

    # The package's connection subtrees are unmodelled, so wiring is a placeholder: a File endpoint
    # needs no port (it can never collide with a real one) and ``deployed=False`` binds nothing at all.
    rendered = tuple(
        Destination(d, "File", f"File(directory={_lit(_placeholder_dir(module_name, d))})")
        for d in destinations
    )
    inbound_call = f"File(directory={_lit(_placeholder_dir(module_name, 'in'))})"
    return (
        Channel(
            module_name,
            "File",
            inbound_call,
            f"{ident.lower()}_router",
            rendered,
            tuple(handlers),
            source_format="xml",
        ),
    )


def _placeholder_dir(module_name: str, leaf: str) -> str:
    """The inert directory a placeholder endpoint points at (it is never deployed, so never polled)."""
    return f"./corepoint-import/{module_name}/{leaf}"


def _collect_sends(steps: tuple[Step, ...]) -> tuple[str, ...]:
    """Every destination name a **live** ``MsgSend`` names, in first-seen order (deduped), depth-first.

    A ``@Disabled`` subtree is skipped, and that skip is load-bearing rather than cosmetic: these names
    become the handler's ``destinations``, and a handler with destinations but no *inline* send falls
    back to emitting a trailing ``return Send(...)``. Walking into a disabled subtree would therefore
    resurrect a switched-off send as live code — the one thing ``@Disabled`` must never do.

    It walks the tree :func:`_has_inline_send` walks (:func:`_live_controls`), so a send it names
    is a send the render emits inline, and never one only a closing ``return`` would make."""
    found: dict[str, None] = {}
    for ctrl in _live_controls(steps):
        if ctrl.kind == "send" and ctrl.args:
            found.setdefault(json.loads(ctrl.args[0]))
    return tuple(found)


def parse_any(text: str, *, source_name: str = "package") -> tuple[Channel, ...]:
    """Parse either export shape: a leading ``<`` selects the validated XML layer, else the JSON one."""
    if text.lstrip("﻿ \t\r\n").startswith("<"):  # a leading BOM must not defeat the sniff
        return parse_package(text, source_name=source_name)
    return parse_export(text)


# --- code generation ---------------------------------------------------------


def generate_module(channel: Channel) -> str:
    """Emit a complete, importable ``@router``/``@handler`` config module for ``channel``.

    The output calls the ADR 0076 vocabulary + :class:`Send` and is designed to pass ``messagefoundry
    check`` and round-trip through ``lens parse`` (every mapped step classifies into a typed action
    row; a TODO marker is a bare comment and so contributes no row at all — never a whole-file
    refusal)."""
    used_vocab: set[str] = set()
    used_connectors: set[str] = {channel.inbound_connector}
    for d in channel.destinations:
        used_connectors.add(d.connector)
    for h in channel.handlers:
        used_vocab.update(_vocabulary_used(h.steps))

    xml = channel.source_format == "xml"
    provenance = (
        [
            "Mechanically translated from a Corepoint `<Package>` XML export — the VALIDATED schema",
            "(ADR 0086 §2 as amended). The package's connection subtrees are not modelled, so the",
            "endpoints below are inert `deployed=False` placeholders: wire the real transports, then",
            "verify every field path and every `# TODO: Corepoint ...` hand-finish marker.",
        ]
        if xml
        else [
            "This module was mechanically translated from a SYNTHETIC-schema Corepoint export (the",
            "superseded JSON model, ADR 0086 §2(a)); the validated input is the XML `<Package>` shape.",
            "The export is untrusted, so the endpoints below are `deployed=False`: review each port,",
            "host and directory, then verify field paths, routing, and any `# TODO: Corepoint ...`",
            "markers before deploying.",
        ]
    )
    lines: list[str] = [
        "# SPDX-License-Identifier: AGPL-3.0-or-later",
        "# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors",
        '"""Generated by `messagefoundry import corepoint` (ADR 0086) — REVIEW before production use.',
        "",
        *provenance,
        '"""',
        "",
    ]

    surface = ["Send", "handler", "inbound", "outbound", "router"]
    if any(_any_live_control(h.steps, lambda c: c.kind == "create") for h in channel.handlers):
        surface.append("Message")  # a MsgCreate binds its handle to Message.parse(...)
    surface_imports = sorted({*surface, *used_connectors})
    lines.append(f"from messagefoundry import {', '.join(surface_imports)}")
    if used_vocab:
        lines.append(f"from messagefoundry.actions import {', '.join(sorted(used_vocab))}")
    lines.append("")

    # Endpoints: inbound (naming its router) + one outbound per destination, all emitted
    # ``deployed=False`` (#233, ADR 0111) — present in the config, binding nothing — so an unfinished
    # import can never open a socket or poll a path. An XML channel's transports are placeholders. A
    # JSON channel's are the export's own text (BACKLOG #1130), and the export is untrusted: a File
    # directory is a whole path with no base to contain it in, so no fold or containment check can make
    # it safe, and a rewrite would silently move the feed. Every endpoint of the channel waits for
    # review together, because undeploying only some would leave a live inbound ACKing messages whose
    # every Send is declined.
    if xml:
        lines.append(
            "# TODO: Corepoint — the export's connection config is not modelled; these endpoints are"
        )
        lines.append(
            "# placeholders. Replace them with the real transports, then drop deployed=False."
        )
    else:
        lines.append(
            "# TODO: Corepoint — these endpoints' ports, hosts and directories came from the export,"
        )
        lines.append("# which is untrusted. Review each one, then drop deployed=False.")
    lines.append(
        f"inbound({_lit(channel.module_name)}, {channel.inbound_call}, "
        f"router={_lit(channel.router_name)}, deployed=False)"
    )
    for d in channel.destinations:
        lines.append(f"outbound({_lit(d.name)}, {d.call}, deployed=False)")
    lines.append("")
    lines.append("")

    # Router: forwards to every LIVE handler (Corepoint routing is per-channel; refine by hand). A
    # handler whose whole <ActionList> carried @Disabled is deliberately NOT forwarded to — routing to it
    # would run a list the operator switched off — but it is named in a comment, never silently missing.
    handler_names = [h.name for h in channel.handlers if not h.disabled]
    switched_off = [h.name for h in channel.handlers if h.disabled]
    lines.append(f"@router({_lit(channel.router_name)})")
    lines.append("def route(msg):  # type: ignore[no-untyped-def]")
    if switched_off:
        lines.append(
            f"    # DISABLED in Corepoint (@Disabled) — NOT routed: {', '.join(switched_off)}"
        )
    rendered_names = ", ".join(_lit(n) for n in handler_names)
    lines.append(
        f"    return [{rendered_names}]  # TODO: Corepoint routing — forwards to all handlers"
    )
    lines.append("")
    lines.append("")

    for hi, h in enumerate(channel.handlers):
        lines.extend(_generate_handler(h))
        if hi != len(channel.handlers) - 1:
            lines.append("")
            lines.append("")

    return "\n".join(lines) + "\n"


# The body of a handler whose whole <ActionList> is @Disabled: it filters, and says why.
_DISABLED_RETURN = (
    "    return None  # DISABLED in Corepoint (@Disabled) — this action-list never ran; "
    "review above before enabling"
)


def _generate_handler(h: Handler) -> list[str]:
    lines = [f"@handler({_lit(h.name)})", f"def {h.name}(msg):  # type: ignore[no-untyped-def]"]
    if h.disabled:
        # The whole action-list carried @Disabled. The def stays — so the switched-off list is visible
        # to whoever finishes the wiring — but its every statement is commented-out pseudo-source, it
        # names no destination, and the router above does not forward to it. Nothing here is live.
        return [*lines, *_generate_steps(h.steps, 1, in_loop=False), _DISABLED_RETURN]
    body: list[str] = []
    # A ``MsgSend`` can sit inside a branch, so an inline-send handler accumulates its Sends where the
    # export put them and returns the list — flattening them to a single trailing Send would silently
    # turn a conditional send into an unconditional one.
    inline_sends = _has_inline_send(h.steps)
    if inline_sends:
        body.append("    sends = []")
    body.extend(_generate_steps(h.steps, 1, in_loop=False))

    # Return the Sends. A handler with no destination filters (returns None); one destination returns a
    # single Send; several return a list of Sends.
    if inline_sends:
        body.append("    return sends")
    elif not h.destinations:
        body.append(
            "    return None  # TODO: Corepoint export named no destination for this handler"
        )
    elif len(h.destinations) == 1:
        body.append(f"    return Send({_lit(h.destinations[0])}, msg)")
    else:
        sends = ", ".join(f"Send({_lit(d)}, msg)" for d in h.destinations)
        body.append(f"    return [{sends}]")
    lines.extend(body)
    return lines


def _generate_steps(steps: tuple[Step, ...], indent: int, *, in_loop: bool) -> list[str]:
    """Render a step tree to source lines at ``indent`` levels of four spaces."""
    pad = "    " * indent
    out: list[str] = []
    for step in steps:
        if isinstance(step, Action):
            parts = [f"{step.target}, {', '.join(step.args)}"] if step.args else [step.target]
            for kw_name, kw_val in step.keywords:
                parts.append(f"{kw_name}={kw_val}")
            out.append(f"{pad}{step.vocabulary}({', '.join(parts)})")
        elif isinstance(step, UnmappedAction):
            # A marker and nothing else. Both fields arrive RAW — on the JSON layer ``source_class``
            # is an arbitrary export string and ``detail`` quotes one — so this render site is where
            # they are escaped for the comment they are about to become (#1683).
            out.append(
                f"{pad}# TODO: Corepoint {_comment_text(step.source_class, 60)} — hand-finish "
                f"({_comment_text(step.detail)})"
            )
        else:
            out.extend(_generate_control(step, indent, in_loop=in_loop and not step.out_of_loop))
    return out


def _generate_control(ctrl: Control, indent: int, *, in_loop: bool) -> list[str]:
    """Render one control construct, then whatever branches it could not continue.

    The tail runs for EVERY kind, so a construct added later cannot silently drop an adopted branch by
    forgetting to ask for it — see :func:`_stray_branches` (BACKLOG #1854)."""
    out = _generate_construct(ctrl, indent, in_loop=in_loop)
    # An orphan's own branches go inside its dead placeholder, which ends the lines above: at its
    # own level they would run for every message (BACKLOG #2685).
    tail = indent + 1 if ctrl.kind in _BRANCH_PARENT else indent
    out.extend(_stray_branches(ctrl, tail, in_loop=in_loop))
    out.extend(_kept_refusal(ctrl, indent))
    return out


# The kinds whose body main did not run: a condition and a loop were dead, and the rest render
# no body at all (:func:`_generate_construct`).
_BODY_NEVER_RAN = frozenset({"if", "for", "while", "send", "clone", "create", "break", "exit"})


def _kept_refusal(ctrl: Control, indent: int) -> list[str]:
    """The live ``raise`` for a dead branch whose body main ran live and which refused a send there
    (owner ruling 2026-11-01, ADR 0086 (c.2)).

    Main inlined an orphan's body at the orphan's own level, and a branch adopted across a step
    was an orphan on main. Under a dead placeholder neither raises, so the handler would go on to
    deliver its other sends where main sent the message to ERROR. So each send's own refusal stays
    where the branch stands: after an orphan's placeholder, or after the chain that adopted the
    branch, since an ``if`` chain has no line between its arms. An enclosing ``try`` re-raises it
    past its handlers, as it does the send's own (:func:`_raises_a_refusal` reads that send in the
    dead body). A branch main ran no body of is left alone, and so is a ``@Disabled`` step in the
    body. Each refusal gets its line, as on main: a hand-finish that deletes one meets the next."""
    branches: tuple[Control, ...] = ()
    if ctrl.kind in _BRANCH_PARENT:
        branches = (ctrl,)
    elif ctrl.kind in ("if", "case"):
        branches = tuple(b for b in ctrl.branches if b.adopted_across)
    pad = "    " * indent
    out: list[str] = []
    for branch in branches:
        for refused in _refused_where_main_ran(branch):
            out.append(
                f"{pad}# TODO: Corepoint {branch.source_verb} never runs, but its "
                f"{refused.source_verb} {_comment_text(_refused_destination(refused))} is "
                f"refused, so the handler stops here — hand-finish"
            )
            out.append(_refusal_line(refused, pad))
    return out


def _refused_destination(send: Control) -> str:
    """Where a refused ``MsgSend`` was going, as its refusal and its comment say it."""
    return f"to {json.loads(send.args[0])}" if send.args else "(no destination named)"


def _refusal_line(send: Control, pad: str) -> str:
    """The ``raise`` a refused ``MsgSend`` renders as (see :func:`_send_refusal`)."""
    message = f"Corepoint import: {send.source_verb} {_refused_destination(send)}: {send.refusal}"
    return f"{pad}raise NotImplementedError({_lit(message)})"


def _refused_where_main_ran(ctrl: Control) -> Iterator[Control]:
    """Each refused ``MsgSend`` on the path main ran live through ``ctrl``, in source order.

    Main's render ran a ``<Block>``, a call, an unmodelled element, a ``Try`` body, a
    ``ChooseFrom``'s steps before its first arm, and an orphan, at the level they stand on; it
    inlined a stray branch and an orphan at that level too. A body it did not run is named in
    :data:`_BODY_NEVER_RAN`, so a kind added later is read rather than dropped, which fails
    closed. A ``Catch`` body ran only if the ``Try`` raised, which depends on the message and is
    not read here; nor is any other raise that does."""
    if ctrl.kind == "disabled" or ctrl.never_ran:
        return
    if _is_refused_send(ctrl):
        yield ctrl
    inlined = [b.body for b in ctrl.branches if not b.never_ran and _main_inlined(ctrl, b)]
    if ctrl.kind not in _BODY_NEVER_RAN:
        inlined.insert(0, ctrl.body)
    for body in inlined:
        for step in body:
            if isinstance(step, Control):
                yield from _refused_where_main_ran(step)


def _main_inlined(ctrl: Control, branch: Control) -> bool:
    """Whether main ran ``branch`` at the level of ``ctrl``: one it could not render as an arm, and
    one it orphaned where this tree adopts it across a step."""
    return branch.adopted_across or not _renders_as_branch(ctrl.kind, branch.kind)


def _generate_construct(ctrl: Control, indent: int, *, in_loop: bool) -> list[str]:
    """Render the construct itself. Conditions are never guessed — they become dead placeholders."""
    pad = "    " * indent
    label = _comment_text(ctrl.detail)
    suffix = f" — hand-finish: {label}" if label else ""

    if ctrl.kind == "disabled":
        return _disabled_lines(ctrl, pad)
    if ctrl.kind in ("block", "call"):
        # A section label / an inlined call: a comment, then the body at the SAME indentation.
        head = f"Corepoint {ctrl.source_verb}"
        if ctrl.kind == "call":
            head += " (called list inlined)"
        out = [f"{pad}# {head}: {label}" if label else f"{pad}# {head}"]
        out.extend(_generate_steps(ctrl.body, indent, in_loop=in_loop))
        return out
    if ctrl.kind == "unknown":
        # An element whose TAG this layer does not model. Its body rides inline under the marker: the
        # element's own scope is lost (it may have been conditional), so the marker says so rather than
        # inventing one — and the subtree is never dropped.
        out = [f"{pad}# TODO: Corepoint <{ctrl.source_verb}> — element not modelled{suffix}"]
        if ctrl.body:
            out.append(
                f"{pad}#   its body is inlined below at THIS indentation — the element's own scope "
                f"is lost, re-scope by hand"
            )
        out.extend(_generate_steps(ctrl.body, indent, in_loop=in_loop))
        return out
    if ctrl.kind == "send":
        if ctrl.refusal:
            # A send of the wrong message. The raise keeps the destination and the ``sends`` list, so
            # the handler neither sends msg here, nor filters silently, nor gains a trailing Send.
            # Reaching this line is a loud ERROR (dead-letter), never a delivery (BACKLOG #313). The
            # outbound stays declared for the hand-finish; ``check`` reports it unreferenced until then,
            # which is accurate: nothing sends to it yet.
            dest = _refused_destination(ctrl)
            return [
                f"{pad}# TODO: Corepoint {ctrl.source_verb} {_comment_text(dest)} — hand-finish: "
                f"{_comment_text(ctrl.refusal)} ({label})",
                _refusal_line(ctrl, pad),
            ]
        if not ctrl.args:
            return [
                f"{pad}# TODO: Corepoint {ctrl.source_verb} — hand-finish: no destination named "
                f"({label})"
            ]
        # A Send holds its message object, and the step 1 path maps a write to msg that follows a
        # send of it, so sending msg itself would let that write change the message already sent
        # whenever [pipeline].snapshot_on_send is off or the handler is called directly (BACKLOG
        # #5823). A step 2 local needs no copy: the binder declines a write to it after its send.
        message = ctrl.message or "msg.copy()"
        return [
            f"{pad}sends.append(Send({ctrl.args[0]}, {message}))  # Corepoint {ctrl.source_verb}"
        ]
    if ctrl.kind in ("clone", "create"):
        # Both halves are generated: the local is a name _Binder made from a handle the gate held to
        # ``%`` plus ASCII letters, digits and underscores, and the expression is a local plus
        # ``.copy()`` or a ``Message.parse`` of a :func:`_lit` literal. No export text reaches here raw.
        local, expression = ctrl.args
        return [f"{pad}{local} = {expression}  # Corepoint {label or ctrl.source_verb}"]
    if ctrl.kind == "break":
        if in_loop:
            return [f"{pad}break  # Corepoint {ctrl.source_verb}"]
        return [f"{pad}# TODO: Corepoint {ctrl.source_verb} outside a loop{_hint(label)}"]
    if ctrl.kind == "exit":
        # ``Returns``/``ActionListExit``/``ActionListStop`` end the list; a bare ``return`` here would
        # silently drop the handler's Sends, so the flow is flagged for a human, never guessed.
        return [f"{pad}# TODO: Corepoint {ctrl.source_verb} (ends this list){suffix}"]
    if ctrl.kind == "try":
        out = [f"{pad}try:"]
        out.extend(_block_body(ctrl.body, indent + 1, in_loop=in_loop))
        # The complement of this filter is what :func:`_stray_branches` marks, so both sides read the
        # same predicate — a ``try`` that learns a new branch kind cannot leave one in neither set.
        handlers = [b for b in ctrl.branches if _renders_as_branch(ctrl.kind, b.kind)]
        if _any_live_control(ctrl.body, _raises_a_refusal):
            # Every Catch renders as ``except Exception:``, which would swallow the refusal's raise
            # and run the Catch body instead: a delivery or a silent filter (BACKLOG #313).
            what = "MsgSend" if _any_live_control(ctrl.body, _is_refused_send) else "Catch"
            out.append(f"{pad}except NotImplementedError:  # a refused {what} above — never caught")
            out.append(f"{pad}    raise")
        # Set only on a ``try`` left with no Catch (:func:`_switch_off_control`).
        if ctrl.catch_off:
            # Main's Catch caught this raise, so no enclosing Catch may: a refusal, which each
            # enclosing ``try`` re-raises past its handlers. Loud, never a delivery.
            message = _lit(f"Corepoint import: {ctrl.source_verb}: {ctrl.catch_off}")
            out.append(
                f"{pad}except Exception:  # TODO: Corepoint {ctrl.source_verb} — hand-finish: "
                f"{_comment_text(ctrl.catch_off)}, so a raise here is refused"
            )
            out.append(f"{pad}    raise NotImplementedError({message})")
        elif not handlers:
            out.append(f"{pad}except Exception:  # TODO: Corepoint Try with no Catch — hand-finish")
            out.append(f"{pad}    raise")
        for branch in handlers:
            out.append(
                f"{pad}except Exception:  # TODO: Corepoint {branch.source_verb}"
                f"{_hint(_comment_text(branch.detail))}"
            )
            out.extend(_block_body(branch.body, indent + 1, in_loop=in_loop))
        return out
    if ctrl.kind == "for":
        out = [f"{pad}for _item in []:  # TODO: Corepoint {ctrl.source_verb}{suffix}"]
        out.extend(_block_body(ctrl.body, indent + 1, in_loop=True))
        return out
    if ctrl.kind == "while":
        out = [f"{pad}while False:  # TODO: Corepoint {ctrl.source_verb}{suffix}"]
        out.extend(_block_body(ctrl.body, indent + 1, in_loop=True))
        return out
    if ctrl.kind in ("if", "case"):
        return _generate_conditional(ctrl, indent, in_loop=in_loop)
    # A branch marker with no construct to continue: a malformed placement, or a step that runs
    # written between a construct and its branch (:func:`_runs_nothing`). A bare ``else:`` would
    # not parse. Its body inlined at THIS level ran for every message, a branch's send among it
    # (BACKLOG #2685), so it fails closed: under a dead placeholder, as every branch is until
    # someone writes its condition. Never lost, and never live.
    out = [
        f"{pad}if False:  # TODO: Corepoint {ctrl.source_verb} with no enclosing construct, so "
        f"this branch never runs{suffix}"
    ]
    out.extend(_block_body(ctrl.body, indent + 1, in_loop=in_loop))
    return out


# The kinds whose body the render emits inside a real Python loop. Read by the render and by
# :func:`_count_steps` alike, so the two cannot disagree on where a ``LoopExit`` is live (#1860).
_LOOP_KINDS = frozenset({"for", "while"})


def _renders_as_branch(parent_kind: str, branch_kind: str) -> bool:
    """Whether :func:`_generate_construct` emits this branch as real Python control flow.

    THE single answer, asked by the render and by :func:`_count_steps` alike, because the summary is a
    count-and-log record and a branch the render only marks must not be reported as shipped. An
    ``if``/``case`` chain takes every branch as an arm — a stray marker there is a mislabelled arm,
    not a loss — while a ``try`` speaks only ``except`` and a loop speaks no branch at all.

    Spelled out rather than read off ``_BRANCH_PARENT``: that table says which construct may ADOPT a
    marker, which is a parse question. This is a render question, and the two part company the moment
    a construct adopts a kind it has no faithful form for — a ``finally`` added to the table would
    otherwise be rendered as ``except Exception:``, which is worse than being marked."""
    if parent_kind in ("if", "case"):
        return True
    return parent_kind == "try" and branch_kind == "except"


def _stray_branches(ctrl: Control, indent: int, *, in_loop: bool) -> list[str]:
    """Render the branches ``ctrl`` cannot continue: a TODO marker, then the body inline.

    :func:`_split_branches` adopts ANY bodyless branch marker written inside a container's own
    ``<List>`` without checking that the marker's construct matches that container, so an ``Else``
    lands on a ``Try`` and a ``Catch`` on a ``ForEach``. Keeping only the branches a render understood
    dropped the rest with their whole bodies, while the summary counted every dropped statement as
    mapped — worse than a plain drop, because it asserted the statement shipped (BACKLOG #1854).

    The marker's own scope is unknowable (the export's intent is not recoverable from a misplaced
    marker), so this degrades exactly as the ``unknown`` arm above does: say what was found, say the
    scope was lost, and inline the body at THIS indentation rather than invent a construct for it.

    A ``@Disabled`` subtree never reaches here (:func:`_parse_statement` returns it before branches are
    split, so it carries none), and the explicit guard keeps it that way: its whole contract is that
    nothing under it is emitted as live code, which inlining a body would break."""
    if ctrl.kind == "disabled":
        return []
    strays = [b for b in ctrl.branches if not _renders_as_branch(ctrl.kind, b.kind)]
    if not strays:
        return []
    # The body is being lifted OUT of the loop it was written inside, so a ``LoopExit`` in it no
    # longer names that loop. Emitting a live ``break`` here would bind it to whatever loop encloses
    # the construct — a silent change of which loop exits — so the loop context is dropped and the
    # ``LoopExit`` degrades to its own marker instead.
    in_loop = in_loop and ctrl.kind not in _LOOP_KINDS
    pad = "    " * indent
    out: list[str] = []
    for branch in strays:
        out.append(
            f"{pad}# TODO: Corepoint {branch.source_verb} cannot continue a Corepoint "
            f"{ctrl.source_verb}{_hint(_comment_text(branch.detail))}"
        )
        if branch.body:
            out.append(
                f"{pad}#   its body is inlined below at THIS indentation — the branch's own scope "
                f"is lost, re-scope by hand"
            )
        out.extend(_generate_steps(branch.body, indent, in_loop=in_loop))
    return out


def _generate_conditional(ctrl: Control, indent: int, *, in_loop: bool) -> list[str]:
    """Render an ``If``/``ChooseFrom`` chain as dead-conditioned ``if``/``elif``/``else`` blocks.

    A Corepoint condition is not a Python expression, so every branch condition is an explicit ``False``
    beside the original text — the generated module is inert until a human writes the real test, rather
    than silently taking a branch the export never meant."""
    pad = "    " * indent
    label = _comment_text(ctrl.detail)
    out: list[str] = []
    if ctrl.kind == "case":
        out.append(
            f"{pad}# Corepoint {ctrl.source_verb}: {label}" if label else f"{pad}# Corepoint"
        )
        # Statements before the first ``Matching`` arm run unconditionally in the export too.
        out.extend(_generate_steps(ctrl.body, indent, in_loop=in_loop))
        opened = False
    else:
        out.append(f"{pad}if False:  # TODO: Corepoint {ctrl.source_verb} condition{_hint(label)}")
        out.extend(_block_body(ctrl.body, indent + 1, in_loop=in_loop))
        opened = True

    last = len(ctrl.branches) - 1
    for i, branch in enumerate(ctrl.branches):
        note = _comment_text(branch.detail)
        if branch.adopted_across:
            note = _led_by(f"a step stands between it and its {ctrl.source_verb}", note)
        if branch.kind == "else" and opened and i == last:
            # A bare ``else:`` under a DEAD (``False``) opener runs its body for EVERY message — the
            # exact inversion of the source, and the reason conditions are placeholders in the first
            # place. While the chain above is still dead, the fallback must be dead too.
            out.append(
                f"{pad}elif False:  # TODO: Corepoint {branch.source_verb} — the If/ElseIf above is "
                f"still a dead placeholder, so a bare `else:` would run this branch for EVERY "
                f"message. Write the If condition, then restore `else:`."
                + (_hint(note) if branch.adopted_across else "")
            )
        elif not opened:
            out.append(f"{pad}if False:  # TODO: Corepoint {branch.source_verb}{_hint(note)}")
            opened = True
        else:
            out.append(f"{pad}elif False:  # TODO: Corepoint {branch.source_verb}{_hint(note)}")
        out.extend(_block_body(branch.body, indent + 1, in_loop=in_loop))
    return out


def _hint(label: str) -> str:
    return f" — hand-finish: {label}" if label else " — hand-finish"


def _block_body(steps: tuple[Step, ...], indent: int, *, in_loop: bool) -> list[str]:
    """Render an indented block body, guaranteeing at least one statement so the module still parses."""
    out = _generate_steps(steps, indent, in_loop=in_loop)
    if not any(not line.lstrip().startswith("#") for line in out):
        out.append("    " * indent + "pass")
    return out


def _disabled_lines(ctrl: Control, pad: str) -> list[str]:
    """Render a ``@Disabled`` subtree as commented-out pseudo-source — visible, never live."""
    out = [
        f"{pad}# DISABLED in Corepoint (@Disabled) — preserved for review, NOT emitted as live code:",
        f"{pad}#   {ctrl.source_verb}: {_comment_text(ctrl.detail)}",
    ]
    out.extend(_disabled_body(ctrl.body, pad, 2))
    return out


def _disabled_body(steps: tuple[Step, ...], pad: str, depth: int) -> list[str]:
    out: list[str] = []
    prefix = f"{pad}#{'  ' * depth}"
    for step in steps:
        if isinstance(step, Action):
            # ``args`` are already rendered literals (escaped by _lit); ``source_class`` is not.
            out.append(
                f"{prefix}{_comment_text(step.source_class, 60)} -> "
                f"{step.vocabulary}({', '.join(step.args)})"
            )
        elif isinstance(step, UnmappedAction):
            out.append(f"{prefix}{_comment_text(step.source_class, 60)} (no vocabulary mapping)")
        else:
            out.append(f"{prefix}{step.source_verb}: {_comment_text(step.detail)}")
            out.extend(_disabled_body(step.body, pad, depth + 1))
            for branch in step.branches:
                out.append(f"{prefix}{branch.source_verb}: {_comment_text(branch.detail)}")
                out.extend(_disabled_body(branch.body, pad, depth + 1))
    return out


def _vocabulary_used(steps: tuple[Step, ...]) -> set[str]:
    """Every vocabulary helper the step tree calls (drives the generated import line)."""
    used: set[str] = set()
    for step in steps:
        if isinstance(step, Action):
            used.add(step.vocabulary)
        elif isinstance(step, Control) and step.kind != "disabled":
            used |= _vocabulary_used(step.body)
            for branch in step.branches:
                used |= _vocabulary_used(branch.body)
    return used


def _has_inline_send(steps: tuple[Step, ...]) -> bool:
    """Whether the tree carries a ``MsgSend`` that must accumulate into a ``sends`` list.

    A send in a Block's or a Call's ``@Data`` is refused and still a send
    (:data:`_LABEL_SEND_REFUSAL`), so a handler ends on the ``return`` main gives it, but for
    one case: a send main left only in a branch of a branch now renders inline, dead, so the
    handler ends on its ``sends`` list where main's closing ``return Send(...)`` delivered it for
    every message (:func:`_lift_branch_branches`)."""
    return _any_live_control(steps, lambda ctrl: ctrl.kind == "send" and bool(ctrl.args))


def _raises_a_refusal(ctrl: Control) -> bool:
    """Whether ``ctrl`` renders as a live ``raise NotImplementedError``: a refused ``MsgSend``
    (see :func:`_send_refusal`), or a ``try`` whose ``Catch`` is switched off
    (:attr:`Control.catch_off`). An enclosing ``try`` re-raises either past its handlers."""
    return _is_refused_send(ctrl) or bool(ctrl.catch_off)


def _is_refused_send(ctrl: Control) -> bool:
    """Whether ``ctrl`` is a refused ``MsgSend`` (see :func:`_send_refusal`)."""
    return ctrl.kind == "send" and bool(ctrl.refusal)


def _any_live_control(steps: tuple[Step, ...], test: Callable[[Control], bool]) -> bool:
    """Whether any live (not ``@Disabled``) control in the tree, branches included, passes ``test``."""
    return any(map(test, _live_controls(steps)))


def _live_controls(steps: tuple[Step, ...]) -> Iterator[Control]:
    """Every live (not ``@Disabled``) control in the tree, depth-first in source order: each
    construct, then its body, then each branch's body. The one walk the send walk
    (:func:`_collect_sends`) and every live test share, so they read what the render emits.
    A branch's own branches are read nowhere: :func:`_lift_branch_branches` leaves none in a
    handler :func:`parse_package` builds."""
    for step in steps:
        if not isinstance(step, Control) or step.kind == "disabled":
            continue
        yield step
        yield from _live_controls(step.body)
        for branch in step.branches:
            yield from _live_controls(branch.body)


# --- top-level entry point ---------------------------------------------------


def _verify_compilable(source: str, target: Path) -> None:
    """Refuse generated source CPython cannot compile, before it reaches disk as a config module.

    :func:`generate_module` builds the module as a STRING, so without this nothing on the import path
    ever asked CPython whether the result parses -- the accept-and-drop the width note near
    ``_MAX_NESTING`` records. Catching only the obvious class would repeat that defect, so the tuple
    is deliberately broad: at least these four are reachable, and each is measured, not assumed.

    * ``SyntaxError`` -- a codegen bug, and what 3.14 raises for a NUL in the source (``ValueError``
      on older builds).
    * ``MemoryError`` -- the width wall. A bounded parser-arena limit rather than heap exhaustion,
      so the interpreter is fully usable afterwards.
    * ``RecursionError`` -- the compiler re-descending source this module emitted; ``_MAX_NESTING``
      bounds only this module's own walk. A flat chain of about 20,000 operands reaches it.
    * ``ValueError`` -- covers ``UnicodeEncodeError``, which a lone surrogate reaching the source
      raises. That is why the tuple names a BASE class here rather than one more leaf: enumerating
      leaves is how the original defect was written.

    Not a merge candidate with the lens's ``_assert_reparses``, which does the same job for rewritten
    Handlers: it raises a different error type, and its own ``except`` is narrower than this one."""
    name = str(target)
    try:
        compile(source, name, "exec")
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        # Report the compiler's own message: it names the limit or character that was rejected, which
        # a bare "could not be generated" would hide from the operator deciding what to do next.
        raise CorepointImportError(
            f"generated module {name!r} could not be compiled and was not written: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def import_corepoint(
    export_path: str | Path, out_dir: str | Path, *, force: bool = False
) -> ImportResult:
    """Parse the export at ``export_path`` and write one config module per channel into ``out_dir``.

    Returns the :class:`ImportResult` count-and-log summary. Raises :class:`CorepointImportError` on a
    malformed export -- including one that is not valid UTF-8, and one whose generated module CPython
    cannot parse -- and :class:`OSError` on a filesystem failure (the CLI maps both to a clean
    error).

    A module already in ``out_dir`` under a name this import would write is refused, naming every
    such file, and nothing is written -- unless ``force`` is true, which replaces the directory entry
    (a symlink there is removed, never written through) (vault BACKLOG #2786). The import's own
    summary tells the operator to hand-finish the generated modules in place, so a second run into the
    same directory would otherwise replace that work with fresh stubs and report success. A write that
    fails part-way removes the modules this run had already created."""
    epath = Path(export_path)
    unreadable: str | None = None
    try:
        text = epath.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        # `UnicodeDecodeError` subclasses `ValueError`, NOT `OSError` -- catching only the latter let a
        # non-UTF-8 export escape as a raw traceback instead of the clean `CorepointImportError` this
        # function's own docstring promises. Same shape as `__main__.py`'s audit-anchor file reader.
        # Raised after the handler: the decode error's `.object` is the whole export (BACKLOG #2085).
        unreadable = f"cannot read export {epath}: {codec_safe_str(exc)}"
    if unreadable is not None:
        raise CorepointImportError(unreadable)

    channels = parse_any(text, source_name=epath.stem)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    results: list[ChannelResult] = []
    assigned: set[str] = set()
    targets: list[Path] = []
    for ch in channels:
        # Two channels can resolve to the same ``module_name`` — either from equal source names or
        # because ``_sanitize`` folds distinct names ("DEMO ADT" vs "DEMO-ADT") onto one stem. Since the
        # module_name is BOTH the filename stem AND the emitted ``inbound()`` connection name, a naive
        # write would silently overwrite the earlier file (losing a channel while the summary claims
        # success) and collide in the registry. De-duplicate deterministically (``IB_DUP`` → ``IB_DUP_2``,
        # ``_3``, …), regenerate so the inbound name matches the new stem, and record the rename in the
        # result so the collision is surfaced — never a silent drop (count-and-log ethos).
        renamed_from: str | None = None
        module_name = _unique_name(ch.module_name, assigned, casefold=True)
        if module_name != ch.module_name:
            renamed_from = ch.module_name
            ch = replace(ch, module_name=module_name)

        source = generate_module(ch)
        mapped = 0
        disabled = 0
        unmapped_classes: list[str] = []
        for h in ch.handlers:
            h_mapped, h_unmapped, h_disabled = _count_steps(h.steps, in_loop=False)
            mapped += h_mapped
            unmapped_classes.extend(h_unmapped)
            disabled += h_disabled
        filename = f"{module_name}.py"
        target = out / filename
        # Every module is generated and compiled before any is written, so a refusal here, or the
        # overwrite refusal below, leaves the directory exactly as it was.
        _verify_compilable(source, target)
        targets.append(target)
        results.append(
            ChannelResult(
                module_name,
                filename,
                source,
                mapped,
                len(unmapped_classes),
                tuple(unmapped_classes),
                renamed_from,
                disabled,
            )
        )

    sources = [(target, result.source) for target, result in zip(targets, results, strict=True)]
    if force:
        _replace_modules(sources)
    else:
        _create_modules(sources, out)
    return ImportResult(tuple(results))


def _create_modules(sources: list[tuple[Path, str]], out: Path) -> None:
    """Write each module as a NEW file, refusing every name already in ``out``; all or nothing.

    The listing is compared case-insensitively: on NTFS, the deployment target, ``IB_acme.py`` and
    ``IB_ACME.py`` are one file even when this import runs on a case-sensitive host. A directory
    entry of any kind counts, a dangling symlink included. The ``"x"`` open is what holds against a
    file that appears after the listing."""
    wanted = {target.name.casefold() for target, _ in sources}
    present = sorted(name for name in os.listdir(out) if name.casefold() in wanted)
    if present:
        raise CorepointImportError(
            f"refusing to overwrite {len(present)} existing module(s) in {out}: "
            f"{', '.join(present)}; pass --force to replace them, or import into another directory"
        )
    created: list[Path] = []
    try:
        for target, source in sources:
            try:
                handle = target.open("x", encoding="utf-8")
            except FileExistsError as exc:
                raise CorepointImportError(
                    f"refusing to overwrite {target.name} in {out}: it appeared during the import; "
                    "pass --force to replace it"
                ) from exc
            created.append(target)
            with handle:
                handle.write(source)
    except BaseException:
        # Whatever stopped the write (an OS error, the race above, Ctrl-C), the modules this run
        # created go, so a re-run is not refused over files the failed run itself left behind.
        for path in created:
            _discard(path)
        raise


def _replace_modules(sources: list[tuple[Path, str]]) -> None:
    """``--force``: stage every module beside its target, then ``os.replace`` each into place.

    A failure while staging leaves every existing module as it was. ``os.replace`` swaps the
    directory entry, so a symlink at the target is replaced and never written through, and each
    module is whole, old or new, at every moment. The staged name is not a ``.py``, so the loader
    never reads one left behind."""
    staged: list[tuple[Path, Path]] = []
    try:
        for target, source in sources:
            temp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
            with temp.open("x", encoding="utf-8") as handle:
                staged.append((temp, target))
                handle.write(source)
        for temp, target in staged:
            os.replace(temp, target)
    finally:
        for temp, _ in staged:
            _discard(temp)


def _discard(path: Path) -> None:
    """Remove ``path`` if it is there; log rather than raise, so the error being handled survives."""
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        _logger.warning("import corepoint: could not remove %s: %s", path, exc)


# Control kinds that ARE faithfully represented in the emitted Python (real ``if``/``for``/``try``/…),
# so they count as mapped. ``block`` is a section label (never an action, so never counted); ``exit``
# has no faithful form and ``unknown`` is an unmodelled element tag — both count unmapped, emitted as a
# TODO marker. The four ``_BRANCH_PARENT`` kinds are faithful only while a construct ADOPTS them, so a
# BRANCH asks :func:`_renders_as_branch` rather than this set, and an orphaned marker counts unmapped.
# ``break`` is faithful only inside a loop, so :func:`_count_steps` also reads its loop context: a
# ``LoopExit`` outside a loop is a TODO marker and counts unmapped (BACKLOG #1860). A ``send`` that is
# refused, or names no destination, is not sent either, and also counts unmapped (BACKLOG #313). A
# ``clone`` or ``create`` is the local a fully understood list binds (BACKLOG #313 step 2).
_MAPPED_CONTROL_KINDS = frozenset(
    {
        "if",
        "elif",
        "else",
        "for",
        "while",
        "try",
        "except",
        "case",
        "match",
        "break",
        "send",
        "call",
        "clone",
        "create",
    }
)


def _count_steps(steps: tuple[Step, ...], *, in_loop: bool) -> tuple[int, list[str], int]:
    """``(mapped, unmapped_source_names, disabled)`` over a step tree — the count-and-log accounting.

    Every source element lands in exactly one bucket: emitted as a vocabulary call or as real control
    flow (*mapped*), emitted as an in-place TODO marker or a refusal — at least an unmapped verb, an
    ``exit``, a ``LoopExit`` outside a loop, an element whose tag is not modelled at all, and a
    ``MsgSend`` that is refused or names no destination (*unmapped*), or preserved as
    commented-out pseudo-source under a ``@Disabled`` element or action-list (*disabled*). Nothing is
    ever silently dropped.

    One element counts twice, on purpose: a construct whose ``@Data`` is a statement
    (:func:`_label_marker`). The construct is counted as it always was, and the statement it carried
    is counted unmapped beside it, because the two are rendered apart. A ``<Call>`` carrying one
    is a plain label and is not counted as a call, so only its statement counts. A ``MsgSend``
    in a Block's or a Call's ``@Data`` counts once too: it is a refused send, which is
    unmapped as any refusal is. The steps of a ``@Disabled`` ``<List>``/``<Actions>`` wrapper
    count disabled once per run that stays together after placement (:func:`_switch_off`).

    The names go through :func:`_comment_text` because the CLI prints them: the import summary is the
    count-and-log record a migrator trusts, and a JSON export naming a class
    ``"Foo\\n  IB_X.py (400 mapped)"`` would otherwise forge a line in it. Same escape, different sink
    — a terminal rather than a generated module — and the same reason, which is that ``class`` is an
    arbitrary export string that has been through no grammar.

    ``in_loop`` is threaded exactly as the render threads it, because the render emits a real
    ``break`` for a ``LoopExit`` only inside a loop and a TODO marker everywhere else. Counting every
    ``break`` mapped reported that marker as shipped (BACKLOG #1860)."""
    mapped = 0
    unmapped: list[str] = []
    disabled = 0
    for step in steps:
        if isinstance(step, Action):
            mapped += 1
        elif isinstance(step, UnmappedAction):
            unmapped.append(_comment_text(step.source_class, 60))
        elif step.kind == "disabled":
            # Counted as one preserved element; its whole subtree rides along in the comment block.
            disabled += 1
        else:
            here = in_loop and not step.out_of_loop
            if step.kind == "send" and (step.refusal or not step.args):
                # Rendered as a raise or a bare TODO, never as the send, so not reported as shipped.
                unmapped.append(step.source_verb)
            elif (
                step.kind in _MAPPED_CONTROL_KINDS
                and step.kind not in _BRANCH_PARENT
                and (step.kind != "break" or here)
            ):
                mapped += 1
            elif step.kind in ("exit", "unknown", "break") or step.kind in _BRANCH_PARENT:
                # "unknown": an unmodelled element TAG. A ``_BRANCH_PARENT`` kind here is a branch
                # marker standing where a statement should be, with no construct to continue: its
                # kind names real Python control flow, so it sits in ``_MAPPED_CONTROL_KINDS``, but
                # only an ADOPTED marker is ever EMITTED as control flow and an orphan degrades to a
                # TODO marker over a dead placeholder (BACKLOG #1854, #2685): it is no branch of
                # anything. Either way it is counted here (and surfaced by name in
                # ``unmapped_classes``) so it is reported, never skipped — its body counts on below.
                # A "break" reaches here only outside a loop, where the render marks it (#1860).
                unmapped.append(step.source_verb)
            # The loop context the render gives each body: a loop's own body is inside it, and a
            # branch of a loop is a stray the render lifts OUT of it (see :func:`_stray_branches`).
            is_loop = step.kind in _LOOP_KINDS
            nested_trees = (
                (step.body, here or is_loop),
                *((b.body, here and not is_loop) for b in step.branches),
            )
            for nested, nested_in_loop in nested_trees:
                n_mapped, n_unmapped, n_disabled = _count_steps(nested, in_loop=nested_in_loop)
                mapped += n_mapped
                unmapped.extend(n_unmapped)
                disabled += n_disabled
            for branch in step.branches:
                # A branch the render cannot emit as control flow becomes a TODO marker instead, so
                # it lands in the unmapped bucket; its body statements are real and counted above.
                # So does one adopted across a step main orphaned it at (:func:`_adopt_branch`).
                if _renders_as_branch(step.kind, branch.kind) and not branch.adopted_across:
                    mapped += 1
                else:
                    unmapped.append(branch.source_verb)
    return mapped, unmapped, disabled


# --- rendering + validation helpers ------------------------------------------


def _lit(value: Any) -> str:
    """Render ``value`` as a SAFE Python literal via :func:`json.dumps`, or raise.

    ``json.dumps`` emits a fully-escaped double-quoted string / list / dict literal, so an untrusted
    export value (even one containing quotes, backslashes, or newlines) rides across as inert data and
    cannot break out of the literal to inject code (CLAUDE.md §5/§8). Two properties of the output are
    load-bearing, and they are why this stays :func:`json.dumps` rather than :func:`repr`:

    * The output is **valid JSON**, which :func:`_collect_sends` relies on — it recovers a ``MsgSend``
      destination by ``json.loads``-ing the rendered argument back. ``repr`` renders a single-quoted
      Python string that ``json.loads`` rejects, so the shipped XML fixture would die on an uncaught
      ``JSONDecodeError`` before any module was written.
    * The output is **double-quoted**, which is ruff's canonical form, so a generated module needs no
      reformatting pass to satisfy the project's own format gate.

    The JSON and Python literal grammars are not the same grammar, though, and the overlap is what
    :func:`_assert_renderable` polices. ``ensure_ascii=False`` is part of the same job: the default
    ASCII escaping turns an astral code point into a ``\\uXXXX`` **surrogate pair** that Python re-reads
    as two lone surrogates, so the raw character is the value-preserving rendering."""
    _assert_renderable(value)
    return json.dumps(value, ensure_ascii=False)


def _assert_renderable(value: Any, where: str = "") -> None:
    """Refuse a value :func:`json.dumps` would render into something the module cannot carry.

    Walks containers, because the unguarded values are not only the top-level ones: an
    ``ItemCodeLookup`` passes its whole ``table`` through :func:`_lit`, so ``{"table": {"M": null}}``
    renders ``{"M": null}`` and raises ``NameError`` the moment the generated module is imported.
    Refusing every non-string scalar instead would be wrong in the other direction — the ``table``
    dict and an ``ItemSplit`` ``destinations`` list are legitimate, working input.

    ``where`` names the position inside the container, so a 200-entry lookup table reports which entry
    is the bad one rather than only that one of them is."""
    if isinstance(value, str):
        _assert_encodable(value, where)
        return
    if value is None or isinstance(value, bool):  # bool before int — bool is an int subclass
        # json.dumps writes null/true/false; Python reads all three as undefined NAMES.
        raise CorepointImportError(
            f"export value{where} is the JSON scalar {json.dumps(value)}, which is not a Python "
            "literal — supply a quoted string instead"
        )
    if isinstance(value, float) and not isfinite(value):
        # json.dumps writes NaN/Infinity/-Infinity by default; Python reads all three as names.
        raise CorepointImportError(
            f"export value{where} is a non-finite number, which is not a Python literal"
        )
    if isinstance(value, (int, float)):
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _assert_renderable(item, f"{where}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CorepointImportError(
                    f"export value{where} has a non-string key {key!r}; json.dumps would silently "
                    "coerce it to a string, changing the value the module carries"
                )
            _assert_encodable(key, f"{where} key {key!r}")
            _assert_renderable(item, f"{where}[{key!r}]")
        return
    raise CorepointImportError(
        f"export value{where} is of type {type(value).__name__}, which has no literal form"
    )


def _assert_encodable(text: str, where: str) -> None:
    """Refuse a string carrying an unpaired surrogate.

    A lone surrogate survives ``json.dumps`` AND Python's own parser, then raises
    ``UnicodeEncodeError`` when the module is written as UTF-8 — a failure at the very last step,
    where the traceback blames the file write rather than the export that caused it. Performing the
    encode is the check: it is the same operation :func:`import_corepoint` will perform later, so
    there is no second definition of "encodable" to drift out of step with it."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        unencodable = safe_exc(exc)  # the position only: str() names the code point itself
    else:
        return
    # Raised after the handler: the encode error's `.object` is the whole value (BACKLOG #2085).
    raise CorepointImportError(
        f"export value{where} carries an unpaired surrogate code point, which cannot be "
        f"encoded as UTF-8 in a generated module: {unencodable}"
    )


def _comment_text(text: str, limit: int = 200) -> str:
    """Flatten untrusted text for safe carriage inside a generated ``#`` comment.

    THE single boundary for text crossing into generated Python as a comment, and it is applied at the
    RENDER site rather than where the value is built: a comment is not a literal, so it needs a
    different escape from :func:`_lit`, and there are more places that build an ``UnmappedAction``
    than there are places that render one. Three jobs, in order:

    * Every run of whitespace — crucially including newlines — collapses to a single space, so a
      crafted ``@Data``/``@Comment`` carrying a line break cannot escape the ``#`` and become a
      statement in the generated module (CLAUDE.md §5/§8).
    * The control characters that are *not* whitespace are then deleted. NUL is the member that
      matters: Python refuses to compile a source string containing one, so a single NUL in an
      export's action-class name turns the whole generated module into a file that cannot be
      imported. The alphabet comes from :mod:`messagefoundry.controlchars` rather than being spelled
      out again here — see that module on why the test lives in exactly one place.
    * Long text is elided, so one pathological value cannot produce a multi-kilobyte comment line."""
    flat = strip_control_chars(" ".join(text.split()))
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def _req_str(obj: dict[str, Any], key: str, ctx: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value:
        raise CorepointImportError(f"{ctx}: missing or non-string required field {key!r}")
    return value


def _opt_str(obj: dict[str, Any], key: str) -> str | None:
    value = obj.get(key)
    return value if isinstance(value, str) and value else None


# Reduce an arbitrary export name to a safe Python identifier / filename stem: keep word chars, fold the
# rest to underscores, ensure it does not start with a digit and is not a Python keyword.
_NON_IDENT = re.compile(r"\W+")
_logger = logging.getLogger(__name__)


def _sanitize(name: str) -> str:
    ident = _NON_IDENT.sub("_", name).strip("_")
    if not ident:
        ident = "channel"
    if ident[0].isdigit():
        ident = f"c_{ident}"
    if keyword.iskeyword(ident):
        ident = f"{ident}_"
    return ident


# A generated CONNECTION name must also pass the loader's rule (BACKLOG #1107), which is stricter than
# a Python identifier: ASCII only, and bounded. So a connection name gets this second fold, and only a
# connection name does -- handler, router and ``def`` names keep ``_sanitize`` alone. A name that
# already passes the rule is returned unchanged, so a legal hyphenated name is never renamed.
_NON_CONNECTION = re.compile(r"[^A-Za-z0-9_-]+")
# Headroom under the rule's ceiling for the writer's ``_<n>`` de-duplication suffix, and, where the
# name is also a file stem, for ``.py`` inside a 255-character filename.
_CONNECTION_NAME_BUDGET = CONNECTION_NAME_MAX_LENGTH - 16


# Every module-level name a generated module reaches besides its own handler ``def``s (vault BACKLOG
# #2788). A ``def`` rebinds the module global of its name, and ``@handler`` returns the function, so a
# list named ``set_field`` would replace the vocabulary helper for every other handler in the module,
# and one named ``handler`` or ``router`` would replace the decorator. So the set is deliberately the
# whole of what the module could import, not only what this import happened to emit: the public
# surface (the ``from messagefoundry import`` line), the vocabulary (``from messagefoundry.actions
# import``), the builtins the emitted code names, and the router's ``route``. The builtins are named
# rather than read from ``dir(builtins)``, which ``site`` and the Python version change, so one export
# yields the same handler ids under one engine version on every interpreter.
_EMITTED_BUILTINS = ("Exception", "NotImplementedError")
_BOUND_NAMES = frozenset({*messagefoundry.__all__, *_actions.__all__, *_EMITTED_BUILTINS, "route"})


def _def_name(raw_name: str, *, lower: bool = False) -> str:
    """The ``def`` identifier for a handler name, folded the way Python folds it.

    CPython NFKC-normalizes an identifier as it parses it, so a fullwidth ``ｓｅｔ_ｆｉｅｌｄ`` would
    define ``set_field``. Normalizing first makes the de-duplication see the name Python will bind.
    ``lower`` applies after the fold (a compatibility letter can fold to an upper-case one) and
    before :func:`_sanitize`, so its keyword guard sees the final identifier."""
    folded = unicodedata.normalize("NFKC", raw_name)
    return _sanitize(folded.lower() if lower else folded)


def _unique_name(name: str, taken: set[str], *, casefold: bool = False) -> str:
    """``name``, or ``name_2``, ``name_3``, ... -- the first not in ``taken``, which it then joins.

    With ``casefold`` the comparison ignores case and ``taken`` holds folded keys: a file stem must
    be unique on a case-insensitive filesystem (NTFS, the deployment target), where ``IB_Acme.py``
    and ``IB_ACME.py`` are one file. Deterministic: the same export always yields the same names, in
    list order."""

    def key(candidate: str) -> str:
        return candidate.casefold() if casefold else candidate

    unique = name
    n = 2
    while key(unique) in taken:
        unique = f"{name}_{n}"
        n += 1
    taken.add(key(unique))
    return unique


def _connection_name(name: str) -> str:
    if is_connection_name(name) and len(name) <= _CONNECTION_NAME_BUDGET:
        return name
    folded = _NON_CONNECTION.sub("_", name).strip("_-")
    if not folded:
        folded = "channel"
    if not ("A" <= folded[0].upper() <= "Z"):
        folded = f"c_{folded}"
    return folded[:_CONNECTION_NAME_BUDGET]
