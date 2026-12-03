# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Rename / delete PRE-FLIGHT over a loaded :class:`Registry` (#152 impact analysis, CLI surface).

:mod:`messagefoundry.config.reachability` computes the reverse-reference index (from ``co_consts``, with
source reads only to tell same-named tables apart) and writes nothing; this module is its I/O twin — it turns that index into the concrete source
edits needed to rename a registered object and rewrite every referent, and applies them to disk.

Two authoring surfaces are covered:

* config-dir ``*.py`` modules — a Router/Handler names its handlers / ``Send()`` outbounds /
  ``code_set()`` (etc.) tables as **string literals**, and an ``inbound(..., router="r")`` names its
  router. These are rewritten with :mod:`tokenize`, so a match is a *plain* ``str`` literal whose
  decoded value is exactly the old name — never a substring, an identifier, a comment, an f-string, a
  bytes literal, or a fragment of an implicit adjacent-string concatenation.
* ``connections.toml`` — a data-authored inbound's ``router = "r"`` binding, a connection's own
  ``name`` definition, and an outbound's ``reingress_to`` or an inbound's ``reply_from`` naming the
  renamed connection, are edited as **text** (no TOML round-trip, so hand-authored formatting/comments
  survive byte-for-byte outside the one edited value). Only the value at that key path in a
  connection entry is touched, and the edited text must parse to the original with exactly those
  values changed. When it does not, a referrer is reported unresolved, and the renamed
  connection's own ``name`` makes the plan refuse, as an unlocated definition does (BACKLOG #5980).

The rewrite is **site-scoped**: only literals at a referrer's sites (its own body, a handler's ``accepts=``
predicate, a module-level statement binding a name it reads, and, for a table rename, the accessor call
in a config helper it reaches) or in the object's own definition statement are touched, so an unrelated
data literal that merely happens to equal the old name — living in a different function — is left alone
(BACKLOG #5620).

Within a site the rewrite is also **role-scoped** (BACKLOG #5980): a literal is rewritten only where it
is the name-bearing argument of its role — the definition's own name argument, a ``Send()`` target, a
router's returned handler names, an inbound's ``router=`` value, a table accessor's first argument, or a
value any of those reads through a local variable or a module binding. An equal literal anywhere else
at the site (a field comparison, a lookup key, a sibling argument) is left alone, and its referrer is
reported unresolved, since it still reads the old name.

``plan_rename`` is a pure computation (it reads files but writes nothing); ``apply_rename`` performs the
writes, preserving each file's exact bytes outside the replaced spans (newline style and the original
quote delimiter of every literal are kept). A dry-run followed by ``--apply`` on an unchanged tree
produces identical edits. Re-applying a plan to a file it wholly renamed already is a no-op; a file
holding only some of its edits, or otherwise changed since the plan read it, is refused with
nothing written (BACKLOG #5980)."""

from __future__ import annotations

import ast
import builtins
import codecs
import contextlib
import io
import logging
import os
import re
import tokenize
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import FunctionType, ModuleType

from messagefoundry.config import atomic_edit
from messagefoundry.config.code_sets import CodeSet
from messagefoundry.config.connections_file import CONNECTIONS_FILE_NAME
from messagefoundry.config.reachability import (
    _TABLE_ACCESSORS,
    SETTING_REFERENCES,
    Reference,
    ReferenceIndex,
    SourceCache,
    _cell_value,
    _function_of,
    build_reference_index,
    captured_values,
    reached_functions,
    source_lines,
    table_kinds,
)
from messagefoundry.config.wiring import (
    CASE_TWIN_TABLES,
    Registry,
    WiringError,
    case_twins,
    config_py_files,
)
from messagefoundry.connection_names import CONNECTION_NAME_PATTERN, is_connection_name
from messagefoundry.controlchars import has_control_char, has_lone_surrogate
from messagefoundry.redaction import safe_exc

_log = logging.getLogger(__name__)

__all__ = [
    "LiteralEdit",
    "PreparedRename",
    "RenamePlan",
    "RenameWriteError",
    "apply_rename",
    "delete_impact",
    "plan_rename",
    "prepare_rename",
    "write_rename",
]

#: The object kinds a rename/delete can target (the registry tables reachability indexes).
RENAMEABLE_KINDS = frozenset(
    {"inbound", "router", "handler", "outbound", "code_set", "reference", "lookup", "fhir_lookup"}
)

#: The rename kinds whose table refuses case twins at load (BACKLOG #5392).
_CASE_TWIN_KINDS = frozenset(kind for kind, _attribute, _label in CASE_TWIN_TABLES)

#: Kinds whose rename implies renaming a file on disk (a ``codesets/<name>.csv`` table), so ``new`` gets
#: the stricter file-stem name-safety codeset_edit enforces. Only ``code_set`` is file-backed: a
#: ``reference`` is declared code-first (``Reference("name", …)`` in a ``.py`` module) — no file moves for
#: it, and its definition literal is rewritten like any other code-first declaration (see
#: :data:`_DECLARATION_FACTORIES`).
_FILE_BACKED_KINDS = frozenset({"code_set"})

#: The registry table kinds, which may share a name with one another (a code set and a reference).
_TABLE_KINDS = frozenset({"code_set", "reference", "lookup", "fhir_lookup"})

#: Code-first declaration factories whose first positional arg is the object's name literal. These specs
#: carry no ``source_file``/``source_line`` (unlike inbound/outbound), so their definition statement is
#: located by parsing config-dir ``.py`` modules (:func:`_scan_declaration_span`). ``code_set`` is absent
#: (file-backed, no ``.py`` definition); inbound/outbound carry their own source line.
_DECLARATION_FACTORIES: dict[str, frozenset[str]] = {
    "reference": frozenset({"Reference"}),
    "lookup": frozenset({"DatabaseLookup"}),
    "fhir_lookup": frozenset({"FhirLookup"}),
}

#: tokenize types that carry no lexical value for adjacent-string-concat detection.
_TRIVIA = frozenset(
    {
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.COMMENT,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
)

#: Token types that begin/end a *string-like* literal for adjacent-concat detection. A plain ``str``
#: (``STRING``) implicitly concatenates with an f-string too — on 3.12+ an f-string is not a ``STRING``
#: token but an ``FSTRING_START``…``FSTRING_END`` run, so a ``STRING`` fragment sitting next to one must
#: still be recognized as a concat (``"a" f"{x}"``) and left un-rewritten, or its runtime value corrupts.
_STRING_LIKE = frozenset({tokenize.STRING, tokenize.FSTRING_START, tokenize.FSTRING_END})

# Prefix + opening delimiter of a string literal (e.g. ``r"``, ``'''``). A bytes/f prefix is rejected
# before this ever runs; the group split lets us preserve an r/u prefix and the exact quote style.
_STRING_OPEN = re.compile(r"^(?P<prefix>[A-Za-z]*)(?P<quote>'''|\"\"\"|'|\")")


@dataclass(frozen=True)
class LiteralEdit:
    """One concrete source edit: replace the literal spanning ``[start, end)`` with ``new_literal``.

    Positions are ``tokenize``/text coordinates — ``start_line``/``end_line`` are 1-based, the columns
    0-based, ``end_col`` exclusive. ``old_literal`` is the exact source text being replaced (including
    its quotes), so :func:`apply_rename` can assert the span before writing; a file whose every span
    already carries ``new_literal`` is left alone."""

    file: str
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    old_literal: str
    new_literal: str

    @property
    def line(self) -> int:
        """The 1-based line the edit anchors to (its start)."""
        return self.start_line

    def as_dict(self) -> dict[str, object]:
        """JSON-friendly view for the CLI (``messagefoundry-toolkit impact --rename-to``)."""
        return {
            "file": self.file,
            "line": self.start_line,
            "col": self.start_col,
            "end_line": self.end_line,
            "end_col": self.end_col,
            "old": self.old_literal,
            "new": self.new_literal,
        }


@dataclass(frozen=True)
class RenamePlan:
    """The edits needed to rename ``(target_kind, old)`` to ``new`` and rewrite its referents.

    ``edits`` are the concrete literal rewrites (the definition + every referent that could be safely
    rewritten). ``unresolved`` names any *real* referrer the reverse index found that carries no covering
    edit — a referent expressed as a form the tokenizer refuses to split (an implicit adjacent-string
    concat like ``Send("OB_" "OLD")`` that folds to the name, a no-interpolation f-string, or a
    dynamically-built name). The definition still renames, so these referents would dangle; surfacing them
    keeps the pre-flight honest instead of silently under-reporting."""

    target_kind: str
    old: str
    new: str
    edits: tuple[LiteralEdit, ...] = ()
    unresolved: tuple[Reference, ...] = ()
    #: (file, its bytes) for each edited file, as read when the plan was made, so applying it to a
    #: file that changed since is refused (BACKLOG #5980). Config modules are small.
    sources: tuple[tuple[str, bytes], ...] = field(default=(), repr=False)

    def as_dict(self) -> dict[str, object]:
        return {
            "op": "rename",
            "kind": self.target_kind,
            "name": self.old,
            "to": self.new,
            "edits": [e.as_dict() for e in self.edits],
            "unresolved": [
                {"referrer_kind": r.referrer_kind, "referrer": r.referrer} for r in self.unresolved
            ],
        }


@dataclass
class _Span:
    """A closed 1-based line range in one file to search for literals (a referrer or a definition)."""

    start: int
    end: int


# --- public API --------------------------------------------------------------


def plan_rename(
    registry: Registry, config_dir: str | Path, target_kind: str, old: str, new: str
) -> RenamePlan:
    """Compute the edits to rename ``(target_kind, old)`` to ``new`` and rewrite every referent.

    Reads source files but writes nothing (the dry-run). Raises :class:`WiringError` on an unknown
    kind, an unsafe ``new`` name, or an ``old`` the registry doesn't hold."""
    if target_kind not in RENAMEABLE_KINDS:
        raise WiringError(
            f"cannot rename kind {target_kind!r}; expected one of {', '.join(sorted(RENAMEABLE_KINDS))}"
        )
    config_dir = Path(config_dir)
    _validate_new_name(config_dir, target_kind, new)
    if not _is_registered(registry, target_kind, old):
        raise WiringError(f"no such {target_kind} {old!r} in the loaded config")
    # Reject a rename onto a name that already denotes a DIFFERENT registered object of the same kind:
    # applying it would write a second definition and load_config would fail loud (e.g. "duplicate
    # outbound connection name"). The file-backed code_set path guards this via a file-existence check in
    # codeset_edit, but the direct CLI rename (and every non-file-backed kind) has no other guard.
    if new != old and _is_registered(registry, target_kind, new):
        raise WiringError(
            f"cannot rename {target_kind} {old!r} to {new!r}: {new!r} already names a "
            f"registered {target_kind}"
        )
    # And onto a case twin of another name in a table graph_problems refuses case twins in
    # (BACKLOG #5392).
    # The same fold, through case_twins: `new` goes last, so a pair naming it is (twin, new).
    if target_kind in _CASE_TWIN_KINDS:
        others = [name for name in _table(registry, target_kind) if name != old]
        twin = next((first for first, second in case_twins([*others, new]) if second == new), None)
        if twin is not None:
            raise WiringError(
                f"cannot rename {target_kind} {old!r} to {new!r}: it differs only in case, width "
                f"or trailing spaces from the registered {target_kind} {twin!r}"
            )

    sources = SourceCache()
    index = build_reference_index(registry, sources)
    # file -> the line spans of the object's own definition, scanned for literals, and the positions in
    # them of its name argument, the only literals there that are rewritten (BACKLOG #5980).
    def_spans: dict[str, list[_Span]] = {}
    def_positions: dict[str, set[_Pos]] = {}
    # (file, literal position) -> the declaring arguments reading a module constant's literal.
    def_readers: dict[tuple[str, _Pos], frozenset[_Pos]] = {}
    # A definition that exists but that this plan cannot read: outside the config dir, with no
    # source, or not found by the declaration scan. Its name would stay old, so the plan refuses.
    unlocated: list[str] = []
    # connections.toml values equal to old that must be rewritten (the name definition, a router
    # binding, a reingress_to / reply_from setting), each with the referrers it carries.
    toml_targets: dict[_TomlTarget, list[Reference]] = {}

    def add_def_span(
        file: str | None, span: _Span | None, positions: Mapping[_Pos, frozenset[_Pos]]
    ) -> None:
        resolved = _under_config_dir(config_dir, file) if file is not None else None
        if resolved is None or span is None:
            unlocated.append(file or "an unreadable source")
            return
        def_spans.setdefault(resolved, []).append(span)
        def_positions.setdefault(resolved, set()).update(positions)
        for pos, args in positions.items():
            if args:
                def_readers[(resolved, pos)] = def_readers.get((resolved, pos), frozenset()) | args
        # A name given through a module constant sits on that constant's line, outside the span.
        def_spans[resolved].extend(
            _Span(line, line) for line, _col in positions if not span.start <= line <= span.end
        )

    # The object's own definition (so the name is actually changed, not only its referents).
    _add_definition_span(
        registry, config_dir, target_kind, old, sources, add_def_span, toml_targets
    )
    toml_defs = {path for path, _table, keys in toml_targets if keys == ("name",)}

    # Every referent edge: rewrite the literal at each site the referrer reads it from (or its toml
    # binding). Keep each py referrer's sites, so a referrer we could not rewrite is surfaced, not
    # dropped -- including one whose source, or one of whose captured values, could not be located.
    # A connection naming another in its settings (an outbound's reingress_to, an inbound's
    # reply_from) is a referrer too (BACKLOG #5966).
    referrers: list[tuple[Reference, list[_Site], bool]] = []
    all_refs = _all_referrers(index, target_kind, old)
    scanned = _scanned_referrers(registry, [ref for ref, _ in all_refs], target_kind, old, sources)
    for ref, found in [
        *(
            (
                ref,
                _referrer_sites(registry, ref, old, target_kind, sources, toml_targets)
                if setting is None
                else _setting_sites(registry, ref, setting, old, sources, toml_targets),
            )
            for ref, setting in all_refs
        ),
        *scanned,
    ]:
        if found is None:
            continue
        sites, complete = found
        in_dir = [
            replace(site, file=resolved)
            for site in sites
            if (resolved := _under_config_dir(config_dir, site.file)) is not None
        ]
        referrers.append((ref, in_dir, complete and len(in_dir) == len(sites)))

    # A table name another table kind also holds (a code set and a reference both called "x"): a
    # referrer's own body may read either, so only a literal passed to this kind's accessor is ours.
    shared_kind = (
        target_kind
        if target_kind in _TABLE_KINDS and len(table_kinds(registry).get(old, [])) > 1
        else None
    )
    ref_sites = [site for _ref, sites, _complete in referrers for site in sites]
    edits: list[LiteralEdit] = []
    # The config modules, listed once on the first module-binding literal: ``None`` inside it when
    # the listing failed, so no binding literal is rewritten.
    listed: list[tuple[str, ...] | None] = []
    files = set(def_spans) | {site.file for site in ref_sites}
    bom_files = frozenset(
        file for file in files if (sources.raw(file) or b"")[:3] == codecs.BOM_UTF8
    )
    for file in sorted(files):
        file_def = def_spans.get(file, [])
        file_sites = [site for site in ref_sites if site.file == file]
        spans = file_def + [site.span for site in file_sites]
        kinds = sources.occurrences(file, old)
        for edit in _py_literal_edits(sources, file, old, new, spans):
            pos = _source_position(edit, bom_files)
            is_def = pos in def_positions.get(file, ())
            if not is_def and not any(
                site.rewrites(pos, kinds, shared_kind) for site in file_sites
            ):
                continue
            # A literal a module binding holds changes every read of that name, so each read must
            # be one this rename means to change. Two literals no reader sees as a string are
            # exempt: a definition's own name argument, and a table accessor's argument
            # (``DIET = code_set("diets")`` still reads the same, renamed table). A definition's
            # constant is checked against the declaring argument that reads it.
            if (is_def and (file, pos) not in def_readers) or (
                target_kind in _TABLE_KINDS and kinds.get(pos) == target_kind
            ):
                edits.append(edit)
                continue
            covering = [
                site
                for _ref, sites, _complete in referrers
                if any(s.file == file and s.rewrites(pos, kinds, shared_kind) for s in sites)
                for site in sites
            ]
            declaring = def_readers.get((file, pos), frozenset())
            if not listed:
                listed.append(_config_modules(config_dir))
            if _binding_read_only_by_referents(sources, listed[0], file, pos, declaring, covering):
                edits.append(edit)
    # A connections.toml referrer whose value could not be rewritten exactly is unresolved.
    toml_unresolved: list[Reference] = []
    for toml_path, table, keys in sorted(toml_targets):
        toml_refs = toml_targets[(toml_path, table, keys)]
        toml_edits = _toml_edits(sources, toml_path, table, keys, old, new)
        if keys == ("name",) and not toml_edits:
            unlocated.append(toml_path)
        elif toml_edits is None or (toml_refs and not toml_edits):
            toml_unresolved.extend(toml_refs)
        edits.extend(toml_edits or ())

    # Deterministic, de-duplicated (a literal reachable from two overlapping spans appears once).
    unique = {(e.file, e.start_line, e.start_col): e for e in edits}
    ordered = sorted(unique.values(), key=lambda e: (e.file, e.start_line, e.start_col))
    edited = {(e.file, *_source_position(e, bom_files)) for e in ordered}
    # The definition's name literal must be among the edits, or --apply would rename every referent
    # and leave the object under its old name: a name that reaches the call through a loop or a
    # comprehension, say, one the tokenizer refused, a constant other code also reads, or a
    # definition this plan cannot read at all. Refuse rather than plan half a rename. A code set's
    # definition is its file, which `codeset rename` moves.
    wanted = {(file, *pos) for file, positions in def_positions.items() for pos in positions}
    if target_kind != "code_set" and (
        unlocated or (not toml_defs and not wanted) or not wanted <= edited
    ):
        where = ", ".join(sorted(set(def_spans) | set(unlocated))) or "the loaded config"
        raise WiringError(
            f"cannot rename {target_kind} {old!r}: the name literal of its definition in {where} "
            "could not be located, or other code reads it too, so the rename would leave the "
            "definition under its old name or change what that code reads; rename it by hand"
        )
    unresolved = tuple(
        dict.fromkeys(
            (*_unresolved_referrers(referrers, edited, old, sources, shared_kind), *toml_unresolved)
        )
    )
    return RenamePlan(
        target_kind=target_kind,
        old=old,
        new=new,
        edits=tuple(ordered),
        unresolved=unresolved,
        sources=_file_bytes(sources, {e.file for e in ordered}),
    )


def _file_bytes(sources: SourceCache, files: Iterable[str]) -> tuple[tuple[str, bytes], ...]:
    """Each edited file's bytes as the plan read them, the ones its edits were computed from. A
    file with none gets no entry, and :func:`prepare_rename` refuses it."""
    out: list[tuple[str, bytes]] = []
    for file in sorted(files):
        raw = sources.raw(file)
        if raw is not None:
            out.append((file, raw))
    return tuple(out)


def apply_rename(plan: RenamePlan) -> list[LiteralEdit]:
    """Write ``plan``'s edits to disk and return the edits actually applied:
    :func:`prepare_rename`, then :func:`write_rename`."""
    return write_rename(prepare_rename(plan))


@dataclass(frozen=True)
class PreparedRename:
    """A plan checked against the files on disk, with each file's original and new bytes."""

    plan: RenamePlan
    files: tuple[tuple[str, bytes, bytes], ...]
    applied: tuple[LiteralEdit, ...]


class RenameWriteError(WiringError):
    """A rename write that did not finish. ``unrestored`` names each file the write wrote or tried
    to write whose restore raised, and that a read after it did not find holding the bytes the plan
    read, because it held other bytes or could not be read. A restore that returned is not read
    again, and a file another editor changed is not checked. ``failed`` names the file whose write
    failed, or is ``None`` when the write stopped before writing any file (BACKLOG #5776)."""

    def __init__(self, message: str, unrestored: list[str], failed: str | None = None) -> None:
        super().__init__(message)
        self.unrestored = unrestored
        self.failed = failed

    def __reduce__(self) -> tuple[type[RenameWriteError], tuple[str, list[str], str | None]]:
        # Exception pickles as cls(*args), and args holds only the message.
        return (type(self), (str(self), self.unrestored, self.failed))


def prepare_rename(plan: RenamePlan) -> PreparedRename:
    """Check ``plan`` against the files on disk and build each file's new bytes, writing nothing.

    Each file is rewritten byte-for-byte outside the replaced spans (newline style preserved). Edits
    are applied bottom-to-top / right-to-left so earlier offsets stay valid. A file whose every span
    already carries the new literal where the edits would have put it (a re-applied plan) is left
    alone, so re-applying is a no-op.

    A file whose bytes differ from the ones the plan read, and that is not wholly renamed already,
    changed after the plan was made: writing the edits would rewrite whatever now sits at their
    spans, or leave a half-renamed config while reporting success. That raises
    :class:`WiringError`, as does a file that cannot be read, decoded or encoded (BACKLOG #5980)."""
    by_file: dict[str, list[LiteralEdit]] = {}
    for edit in plan.edits:
        by_file.setdefault(edit.file, []).append(edit)
    planned = dict(plan.sources)

    files: list[tuple[str, bytes, bytes]] = []
    applied: list[LiteralEdit] = []
    stale: list[LiteralEdit] = []
    for file, file_edits in by_file.items():
        # A UnicodeDecodeError holds the whole file in .object. Only its type name leaves the
        # handler, and the raise comes after the handler ends, so the error is not chained.
        unreadable: str | None = None
        try:
            raw = Path(file).read_bytes()
            # Split on \n, \r\n and \r only: the plan numbered lines by tokenizing a universal-newline
            # read, which breaks on exactly those, so an edit's line is the line it names here too.
            lines = source_lines(raw.decode("utf-8"))
        except OSError as exc:
            # An OSError holds no body, so it stays chained for its errno and filename.
            raise WiringError(
                f"cannot apply the rename of {plan.target_kind} {plan.old!r}: {file} could not "
                f"be read ({type(exc).__name__}). Nothing was written"
            ) from exc
        except UnicodeDecodeError as exc:
            unreadable = type(exc).__name__
        if unreadable is not None:
            raise WiringError(
                f"cannot apply the rename of {plan.target_kind} {plan.old!r}: {file} could not "
                f"be read ({unreadable}). Nothing was written"
            )
        unchanged = planned.get(file) == raw
        missing = [e for e in file_edits if _span_text(lines, e) != e.old_literal]
        if unchanged and not missing:
            for edit in sorted(file_edits, key=lambda e: (e.start_line, e.start_col), reverse=True):
                _apply_one(lines, edit)
            # A UnicodeEncodeError holds the whole edited text in .object. The raise comes after
            # the handler ends, so the error is not chained.
            new_bytes: bytes | None
            try:
                new_bytes = "".join(lines).encode("utf-8")
            except UnicodeEncodeError:
                new_bytes = None
            if new_bytes is None:
                raise WiringError(
                    f"cannot apply the rename of {plan.target_kind} {plan.old!r}: the new name "
                    "cannot be written as UTF-8. Nothing was written"
                )
            files.append((file, raw, new_bytes))
            applied.extend(file_edits)
        elif len(missing) < len(file_edits) or not _already_renamed(lines, file_edits):
            stale.extend(missing or file_edits)
    if stale:
        where = ", ".join(sorted({f"{e.file}:{e.start_line}" for e in stale}))
        raise WiringError(
            f"cannot apply the rename of {plan.target_kind} {plan.old!r}: the file changed after "
            f"the plan was made ({where}). Nothing was written; plan the rename again"
        )
    return PreparedRename(plan=plan, files=tuple(files), applied=tuple(applied))


def write_rename(prepared: PreparedRename) -> list[LiteralEdit]:
    """Write a :func:`prepare_rename` result and return the edits applied.

    The writes run under the config editors' cross-process edit lock
    (:func:`~messagefoundry.config.atomic_edit.edit_lock`) of every directory holding an edited
    file, and each file is read again under it: one whose bytes are no longer those
    :func:`prepare_rename` read was changed by another edit in between, and writing would drop that
    edit, so that raises :class:`RenameWriteError` with nothing written (BACKLOG #5980). Blocking,
    like the lock: call it off the event loop.

    A write that fails restores every file already written, and the failing one if it changed, from
    the bytes read, then raises :class:`RenameWriteError` naming the file whose write failed and
    any file whose restore raised and that was not then read back as restored. An interrupt inside
    a write or between two files
    restores the same way before it propagates."""
    plan = prepared.plan
    with _rename_locks(file for file, _raw, _new in prepared.files):
        changed = rewritten_files(prepared)
        if changed:
            raise RenameWriteError(
                f"cannot apply the rename of {plan.target_kind} {plan.old!r}: "
                f"{', '.join(changed)} changed or could not be read after the plan was checked. "
                "Nothing was written; plan the rename again",
                [],
            )
        # Each file is listed before its write, so an interrupt landing after a write returned,
        # such as at the loop's next turn, restores it too; _restore leaves alone a file that still
        # holds the bytes read (BACKLOG #5776).
        written: list[tuple[str, bytes, bytes]] = []
        try:
            for file, raw, new_bytes in prepared.files:
                written.append((file, raw, new_bytes))
                _replace(file, new_bytes)
        except (OSError, WiringError) as exc:
            left = _restore(written)
            raise RenameWriteError(
                f"cannot apply the rename of {plan.target_kind} {plan.old!r}: writing {file} "
                f"failed ({type(exc).__name__}), so the files already written were "
                f"restored{_unrestored_text(left)}",
                [f for f, _held_new in left],
                file,
            ) from exc
        except BaseException as cut:
            # An interrupt (Ctrl-C, SystemExit) or an unexpected error inside a write or between
            # two files must not leave the rename half applied: the files written go back before it
            # propagates, and any that could not be is logged, since it carries no such report.
            how = f"failed ({type(cut).__name__})" if isinstance(cut, Exception) else "interrupted"
            still_left: list[tuple[str, bool]] | None = None
            try:
                still_left = _restore(written)
            finally:
                # In a finally, so a second cut inside the restore still leaves the log line.
                if still_left is None:
                    _log.error(
                        "rename of %s %r %s, and its restore was cut off too; these may still hold "
                        "the new name: %s",
                        plan.target_kind,
                        plan.old,
                        how,
                        ", ".join(Path(f).name for f, _raw, _new in written),
                    )
                elif still_left:
                    _log.error(
                        "rename of %s %r %s, and not every file written could be restored%s",
                        plan.target_kind,
                        plan.old,
                        how,
                        _unrestored_text(still_left, names=True),
                    )
            raise
    return list(prepared.applied)


def _unrestored_text(left: list[tuple[str, bool]], *, names: bool = False) -> str:
    """What a failed write says of the files :func:`_restore` left, each by what it was read back
    as: the new bytes, or neither version (BACKLOG #5776). With ``names``, bare file names, for a
    log line."""

    def joined(files: list[str]) -> str:
        return ", ".join(Path(f).name if names else f for f in files)

    held_new = [file for file, is_new in left if is_new]
    other = [file for file, is_new in left if not is_new]
    return (f"; these still hold the new name: {joined(held_new)}" if held_new else "") + (
        f"; these could not be read back as either version: {joined(other)}" if other else ""
    )


def rewritten_files(prepared: PreparedRename) -> list[str]:
    """The files of ``prepared`` that no longer hold the bytes :func:`prepare_rename` read, read
    from disk now. A caller that must undo its own step after :func:`write_rename` raised, at any
    point, reads here which references are left rewritten rather than trusting the write's own
    bookkeeping, which an interrupt can cut short. A file that cannot be read counts as rewritten."""
    return [file for file, state in file_states(prepared).items() if state != "old"]


def file_states(prepared: PreparedRename) -> dict[str, str]:
    """Each file of ``prepared``, read from disk once now, as ``"old"`` (the bytes the plan read),
    ``"new"`` (the bytes the rename writes) or ``"other"`` (anything else, or unreadable). Left
    rewritten, by :func:`rewritten_files`'s rule, is any state but ``"old"``; a report tells
    ``"new"`` from ``"other"``, such as another editor's change, from the same read."""
    states: dict[str, str] = {}
    for file, raw, new in prepared.files:
        held = _read_or_none(file)
        states[file] = "old" if held == raw else "new" if held == new else "other"
    return states


def _still_reads(file: str, raw: bytes) -> bool:
    """Whether ``file`` still holds ``raw``; one that cannot be read does not."""
    return _read_or_none(file) == raw


@contextlib.contextmanager
def _rename_locks(files: Iterable[str]) -> Iterator[None]:
    """Hold the edit lock of each directory holding one of ``files``, taken in one sorted order so
    two renames cannot each hold one lock and wait on the other's. A lock that stays held past its
    timeout, or a directory that refuses the lock file, raises :class:`RenameWriteError` with
    nothing written, so a caller that moved a code set first moves it back."""
    # Keyed as edit_lock keys its own lock file, so two files of one directory take one lock.
    by_dir: dict[str, Path] = {}
    with contextlib.ExitStack() as stack:
        try:
            for file in files:
                path = Path(file)
                lock = atomic_edit.lock_path_for(path).resolve()
                by_dir.setdefault(os.path.normcase(str(lock)), path)
            for key in sorted(by_dir):
                stack.enter_context(
                    atomic_edit.edit_lock(
                        by_dir[key], busy_error=WiringError, refused_error=WiringError
                    )
                )
        except (WiringError, OSError) as exc:
            raise RenameWriteError(
                f"cannot take the config edit lock for the rename ({exc}). Nothing was written",
                [],
            ) from exc
        yield


def _replace(file: str, data: bytes) -> None:
    """Replace ``file`` with ``data`` through the config editors' atomic write: a candidate beside
    it, flushed to disk, renamed over it. A write that fails or is interrupted part way leaves the
    live file whole, never truncated (BACKLOG #5980). The plan's bytes were checked when it was
    prepared, so the candidate needs no further validation."""
    atomic_edit.replace_validated(Path(file), data, _accept_candidate, refused_error=WiringError)


def _accept_candidate(_candidate: Path) -> None:
    """:func:`_replace`'s validation: :func:`prepare_rename` has already checked the bytes."""


def _restore(files: list[tuple[str, bytes, bytes]]) -> list[tuple[str, bool]]:
    """Write each file's original bytes back where a read finds they changed or cannot be read,
    returning each file whose restore raised and that a read after it did not find holding them,
    with whether that read found its new bytes. A file read as holding its original bytes is left
    alone, and a restore that returned is not read again. A restore that raises is read once more
    rather than taken at its word (BACKLOG #5776). Log lines name files by bare name only."""
    left: list[tuple[str, bool]] = []
    for file, raw, new in files:
        if _still_reads(file, raw):
            continue
        try:
            _replace(file, raw)
        except (OSError, WiringError) as exc:
            held = _read_or_none(file)
            if held == raw:
                _log.warning(
                    "rename restored %s, though its write raised %s",
                    Path(file).name,
                    type(exc).__name__,
                )
                continue
            _log.warning("rename could not restore %s: %s", Path(file).name, type(exc).__name__)
            left.append((file, held == new))
    return left


def _read_or_none(file: str) -> bytes | None:
    """``file``'s bytes, or ``None`` when it cannot be read."""
    try:
        return Path(file).read_bytes()
    except OSError as exc:
        _log.debug("rename could not re-read %s: %s", Path(file).name, type(exc).__name__)
        return None


def delete_impact(index: ReferenceIndex, target_kind: str, name: str) -> list[Reference]:
    """The live referrers that would dangle if ``(target_kind, name)`` were deleted — the delete
    pre-flight warning. A thin, honest reuse of :meth:`ReferenceIndex.referrers`."""
    return index.referrers(target_kind, name)


# --- span collection ---------------------------------------------------------


def _add_definition_span(
    registry: Registry,
    config_dir: Path,
    target_kind: str,
    old: str,
    sources: SourceCache,
    add_py_span: Callable[[str | None, _Span | None, Mapping[_Pos, frozenset[_Pos]]], None],
    toml_targets: dict[_TomlTarget, list[Reference]],
) -> None:
    """Scope the object's own definition (``@router("old")`` / ``outbound("old", …)`` /
    ``DatabaseLookup("old", …)`` / a TOML ``name = "old"``), with the position of its name argument,
    the one literal there a rename rewrites: a sibling argument equal to the old name (an inbound's
    ``router=`` naming a router of the same name) is another object's (BACKLOG #5980). The file-backed
    ``code_set`` kind has no ``.py`` definition — its file move is the caller's job — so nothing is
    added for it here."""
    if target_kind in ("router", "handler"):
        table = registry.routers if target_kind == "router" else registry.handlers
        fn = table.get(old)
        if fn is not None:
            file, span = _fn_span(fn)
            positions = (
                _decorator_positions(sources, file, span, fn, old, target_kind)
                if file is not None and span is not None
                else {}
            )
            add_py_span(file, span, positions)
        return
    if target_kind in ("inbound", "outbound"):
        conn = (registry.inbound if target_kind == "inbound" else registry.outbound).get(old)
        if conn is None:
            return
        if conn.source_line is not None and conn.source_file:
            add_py_span(
                conn.source_file,
                _statement_span(conn.source_file, conn.source_line),
                _call_line_positions(sources, conn.source_file, conn.source_line, old, target_kind),
            )
        elif conn.source_file and _is_connections_toml(conn.source_file):
            toml_targets.setdefault((conn.source_file, target_kind, ("name",)), [])
        else:
            # Declared somewhere this plan cannot read, so its name cannot be rewritten.
            add_py_span(None, None, {})
        return
    if target_kind in _DECLARATION_FACTORIES:
        # lookup/fhir_lookup/reference are code-first declarations (``DatabaseLookup("old", …)`` etc.)
        # whose spec records no source line — locate the declaring statement by parsing the modules.
        # The scan found the declaring call itself, so its name argument is taken from it, never
        # re-found by line: a declaration wrapped in another call (with_smart_backend(...)) is
        # still the one renamed.
        add_py_span(
            *_scan_declaration_span(config_dir, _DECLARATION_FACTORIES[target_kind], old, sources)
        )


@dataclass(frozen=True)
class _Site:
    """One place a referrer reads the old name from: a line span in one file.

    ``allowed`` is ``None`` for a site whose every literal equal to the old name is a referent (the
    referrer's own body, an inbound's statement, a non-table binding such as ``TARGET = "OB_X"``). A
    site the referrer only reaches (a helper, a module-level binding) for a table rename names its
    referent positions instead: the literals passed to that table kind's accessor, or a bare
    ``NAME = "old"`` value, so an unrelated equal literal there (a dict key, a label) is left alone.

    ``rewritable``, when set, narrows the rewrite to the literals in a referent role (BACKLOG #5980): a
    site whose every equal literal is counted still rewrites only a ``Send()`` target, a returned
    handler name and the like, so an equal literal in another role is left alone and, being still
    counted, reports its referrer unresolved. ``ignored`` holds the literals at the site that are not
    a referent at all and so are neither rewritten nor counted: the referrer's own registering
    ``@handler("name")`` argument, when the referrer is named like the target. ``reads`` holds the
    ids of the function's name reads a role takes or that do not depend on the value, so a module
    binding read anywhere else in the body is not rewritten. ``returned`` holds the referent
    positions a helper (``helper``, its name) hands back as its return value: rewriting one changes
    every caller's value, so each call must be one a role reads."""

    file: str
    span: _Span
    allowed: frozenset[tuple[int, int]] | None
    rewritable: frozenset[tuple[int, int]] | None = None
    ignored: frozenset[tuple[int, int]] = frozenset()
    reads: frozenset[_Key] = frozenset()
    returned: frozenset[tuple[int, int]] = frozenset()
    helper: str | None = None

    def rewrites(
        self,
        pos: tuple[int, int],
        kinds: Mapping[tuple[int, int], str | None],
        shared_kind: str | None,
    ) -> bool:
        """Whether the literal at ``pos`` is one of this site's referents."""
        if pos in self.ignored or (self.rewritable is not None and pos not in self.rewritable):
            return False
        if self.allowed is not None:
            return pos in self.allowed
        if not self.span.start <= pos[0] <= self.span.end:
            return False
        return shared_kind is None or kinds.get(pos) == shared_kind

    def occurrences(
        self, kinds: Mapping[tuple[int, int], str | None], shared_kind: str | None
    ) -> set[tuple[str, int, int]]:
        """Every referent position at this site that a complete rename must edit. With
        ``shared_kind`` set, a literal passed to another table kind's accessor belongs to that table
        and is not counted; any other literal is, since it may read either."""
        if self.allowed is not None:
            return {(self.file, line, col) for line, col in self.allowed}
        return {
            (self.file, line, col)
            for (line, col), kind in kinds.items()
            if self.span.start <= line <= self.span.end
            and (line, col) not in self.ignored
            and not (shared_kind is not None and kind is not None and kind != shared_kind)
        }


def _referrer_sites(
    registry: Registry,
    ref: Reference,
    old: str,
    target_kind: str,
    sources: SourceCache,
    toml_targets: dict[_TomlTarget, list[Reference]],
    held: list[bool] | None = None,
    opaque: list[bool] | None = None,
) -> tuple[list[_Site], bool] | None:
    """The ``.py`` sites one referent edge reads ``old`` from, and whether every value the referrer
    captures holding ``old`` was located; ``None`` for a ``connections.toml`` router binding
    (recorded in ``toml_targets`` instead). ``held``, when given, gets ``True`` appended when a
    module container a role reads holds ``old``, located or not, a value passed where it is
    never rewritten may hold it, or a role takes the return of a call that does not resolve to a
    scanned function of the name it is called by (at least a builtin other than the builtin
    zero-argument ``set()``, ``list()``, ``tuple()``, ``frozenset()`` or ``dict()`` or a copying
    ``list(x)``-like call, a name the function binds itself, a method on a value whose receiver
    carries anything, or a function from outside the config);
    ``opaque`` gets ``True``
    when a role reads a value the scan cannot follow.

    A router/handler's sites are its own body and, for a handler, its ``accepts=`` predicate's; for a
    table rename, the config-authored helpers either reaches; and each module-level statement that
    binds a global or module attribute one of them reads and holds ``old`` (``TARGET = "OB_X"``,
    ``DIET = code_set("diets")``), in its own module or a config module it reads through (BACKLOG
    #5620). An inbound's site is its definition statement. A referrer with no sites, or one that
    captures ``old`` through a binding no site holds (``from _consts import TARGET``, a closure), is
    reported unresolved by the caller."""
    table_kind = target_kind if target_kind in _TABLE_KINDS else None
    if ref.referrer_kind in ("router", "handler"):
        table = registry.routers if ref.referrer_kind == "router" else registry.handlers
        fn = table.get(ref.referrer)
        if fn is None:
            return [], False
        roots: list[object] = [fn]
        if ref.referrer_kind == "handler" and ref.referrer in registry.handler_accepts:
            roots.append(registry.handler_accepts[ref.referrer])
        sites: list[_Site] = []
        # A referrer whose own function cannot be read is unresolved. A predicate that is not a plain
        # function (a partial, a callable instance) is not: the index cannot read it either, so no
        # edge came from it.
        complete = bool(reached_functions(fn))
        # The registering decorator's name argument names the referrer, not a referent: counting it
        # would report a handler named like its outbound unresolved, at its own site and at an
        # accepts= lambda's, which spans the same decorator. Its other decorators stay in the
        # site, so an equal literal there is still counted.
        own_file, own_span = _fn_span(fn)
        ignored = (
            frozenset(
                _decorator_positions(
                    sources, own_file, own_span, fn, old, ref.referrer_kind, registering_only=True
                )
            )
            if own_file is not None and own_span is not None
            else frozenset()
        )
        funcs: list[tuple[int, FunctionType, str, _Span]] = []
        reached: list[FunctionType] = []
        for root in roots:
            for depth, func in enumerate(reached_functions(root)):
                reached.append(func)
                file, span = _fn_span(func)
                if file is None or span is None:
                    complete = complete and depth > 0
                else:
                    funcs.append((depth, func, file, span))
        # The scan knows a helper by its bare name (``_a.pick()`` and ``_b.pick()`` are both
        # ``pick``), so two reached functions sharing one cannot be told apart: one's return or
        # parameter would be taken for the other's. Such a referrer is unresolved (BACKLOG #5980).
        # Code objects compare by content, so two helpers with one body are told apart by place.
        by_name: dict[str, set[tuple[str, int]]] = {}
        for func in reached:
            if func.__name__ != "<lambda>":
                code = func.__code__
                by_name.setdefault(func.__name__, set()).add(
                    (code.co_filename, code.co_firstlineno)
                )
        scans = _scan_referrer(sources, funcs, old, ref.referrer_kind, table_kind)
        # Only a shared name the scan resolves through matters: one whose return a role reads,
        # or one with role parameters. Two unrelated formatters of one name do not.
        used = {name for scan in scans for name in scan.calls | scan.iter_calls} | {
            func.__name__
            for (_depth, func, *_rest), scan in zip(funcs, scans, strict=True)
            if scan.slots or scan.passes or scan.iter_slots or scan.iter_passes or scan.taints
        }
        complete = complete and not any(
            len(codes) > 1 and name in used for name, codes in by_name.items()
        )
        # A role that takes the return of a call no scanned function answers -- at least a builtin
        # such as ``str(TARGET)``, a module-level lambda, a local def, or a method on a value --
        # carries a value the scan never sees, so the referrer is unresolved rather than reported
        # clean. The callee is resolved to the object it names where the call sits, so a builtin or
        # a local def sharing a reached helper's name is not taken for it (BACKLOG #5980).
        # Only a function the scan read the source of answers a call.
        reached_ids = {id(func) for _depth, func, *_rest in funcs}
        unfollowed_call = any(
            not _followed_callee(func, callee, reached_ids, scan.nested_locals)
            for (_depth, func, *_rest), scan in zip(funcs, scans, strict=True)
            for callee in scan.unfollowable
        )
        complete = complete and not unfollowed_call
        if held is not None and unfollowed_call:
            held.append(True)
        role_globals = {name for scan in scans for name in scan.globals}
        role_attrs = {name for scan in scans for name in scan.attrs}
        iter_globals = {name for scan in scans for name in scan.iter_globals}
        iter_attrs = {name for scan in scans for name in scan.iter_attrs}
        for (depth, func, file, span), scan in zip(funcs, scans, strict=True):
            rewritable = set(scan.positions)
            # A default is rewritten only for a parameter that reaches a referent role, or, for a
            # table rename, when it is itself the accessor's argument (``cs=code_set("diets")``);
            # one read any other way (``if t == "x"``) is left and counted (BACKLOG #5980).
            by_value = {name for _i, name in scan.slots | scan.passes}
            by_element = frozenset(name for _i, name in scan.iter_slots | scan.iter_passes)
            defaults = _default_positions(sources, func, file, span, old)
            rewritable |= _default_positions(sources, func, file, span, old, by_value, by_element)
            # A pass-through parameter's default reaches only the return value, which every
            # caller of the helper reads, so it is held to the returned literals' rule.
            pass_defaults = _default_positions(
                sources,
                func,
                file,
                span,
                old,
                {name for _i, name in scan.passes},
                frozenset(name for _i, name in scan.iter_passes),
            )
            accessor = (
                _accessor_positions(sources, file, span, old, table_kind)
                if table_kind is not None
                else set()
            )
            rewritable |= defaults & accessor
            # A helper's return value is read by its callers, each of which must be in a role.
            returned = frozenset(scan.returned | pass_defaults) if depth > 0 else frozenset()
            helper = func.__name__ if depth > 0 else None
            if table_kind is None or depth == 0:
                # ``ignored`` holds bare positions in the decorator's own file; a helper elsewhere
                # at the same (line, col) is a referent and must stay counted.
                own = ignored if file == own_file else frozenset()
                allowed: frozenset[_Pos] | None = None
                role = rewritable
            else:
                # A helper the referrer reaches counts its accessor calls, its role values and
                # its defaults: a default left because its parameter is read in no role reports
                # the referrer rather than leaving the helper reading the old table.
                own = frozenset()
                role = accessor | rewritable
                kinds = sources.occurrences(file, old)
                allowed = frozenset(
                    role | {pos for pos in defaults if kinds.get(pos) in (None, table_kind)}
                )
            sites.append(
                _Site(file, span, allowed, frozenset(role), own, scan.reads, returned, helper)
            )
        # A local that carries a rewritten literal into another read leaves the referrer unresolved.
        complete = complete and not any(scan.unsafe or scan.unfollowed for scan in scans)
        # An argument for a role parameter that is also read elsewhere is never rewritten, so one
        # that may hold the old name leaves the referrer unresolved (BACKLOG #5980).
        taint_globals = {name for scan in scans for name in scan.taint_globals}
        taint_attrs = {name for scan in scans for name in scan.taint_attrs}
        tainted = (
            any(scan.tainted for scan in scans)
            or bool(taint_globals or taint_attrs)
            and any(
                _holds_either(captured.value, old)
                for func in reached
                for captured in captured_values(func, func.__module__)
                if captured.source != "default"
                and captured.name
                in (taint_attrs if captured.source == "attribute" else taint_globals)
            )
        )
        complete = complete and not tainted
        # A module table a role takes the elements of a value of: an inner dict holding the name
        # would have its values rewritten and its keys, the elements, missed.
        nested = {name for scan in scans for name in scan.nested}
        nested_attrs = {name for scan in scans for name in scan.nested_attrs}
        inner_held = bool(nested or nested_attrs) and any(
            isinstance(captured.value, dict)
            and any(
                isinstance(inner, dict) and _holds_either(inner, old)
                for inner in captured.value.values()
            )
            for func in reached
            for captured in captured_values(func, func.__module__)
            if captured.source != "default"
            and captured.name in (nested_attrs if captured.source == "attribute" else nested)
        )
        complete = complete and not inner_held
        if held is not None and inner_held:
            held.append(True)
        if held is not None and tainted:
            held.append(True)
        if opaque is not None and any(scan.opaque for scan in scans):
            opaque.append(True)
        for func in reached:
            bound_sites, located, role_held = _module_binding_sites(
                func, old, table_kind, sources, role_globals, role_attrs, iter_globals, iter_attrs
            )
            sites.extend(bound_sites)
            complete = complete and located
            if role_held and held is not None:
                held.append(True)
        return sites, complete
    if ref.referrer_kind == "inbound":
        conn = registry.inbound.get(ref.referrer)
        if conn is None:
            return [], False
        if conn.source_line is not None and conn.source_file:
            span = _statement_span(conn.source_file, conn.source_line)
            if span is None:
                return [], False
            # The statement is a declaration, not logic: only its router= value is the referent, and
            # the inbound's own name or a sibling argument equal to the router's is another value
            # (BACKLOG #5980). A router= the statement does not spell leaves the site empty, which
            # reports the inbound unresolved.
            binding = _keyword_value_positions(
                sources, conn.source_file, span, old, "router", "inbound"
            )
            return [_Site(conn.source_file, span, binding)], True
        if conn.source_file and _is_connections_toml(conn.source_file):
            # The referent edge is the router binding; rewrite only the `router = "..."` value.
            toml_targets.setdefault((conn.source_file, "inbound", ("router",)), []).append(ref)
            return None
        return [], False
    # A referrer kind this function does not read: reported unresolved, never dropped.
    return [], False


#: The settings' names, which are also the relation the index tags each such edge with.
_SETTING_NAMES = frozenset(setting for _kind, setting, _target in SETTING_REFERENCES)


def _all_referrers(
    index: ReferenceIndex, target_kind: str, old: str
) -> list[tuple[Reference, str | None]]:
    """Every referrer of ``(target_kind, old)``, each with the connection setting it names the
    target in, or ``None`` for a referrer read from its code or its router binding.

    The index tags a connection naming another in a setting (an outbound's ``reingress_to``, an
    ``Http`` inbound's ``reply_from``, either an ``env()`` set after the load naming it) with
    that setting as its relation, so it is never read as a router binding (BACKLOG #5966)."""
    return [
        (ref, ref.relation if ref.relation in _SETTING_NAMES else None)
        for ref in index.referrers(target_kind, old)
    ]


def _setting_sites(
    registry: Registry,
    ref: Reference,
    setting: str,
    old: str,
    sources: SourceCache,
    toml_targets: dict[_TomlTarget, list[Reference]],
) -> tuple[list[_Site], bool] | None:
    """The site a connection names ``old`` at in its ``setting`` (``reingress_to`` / ``reply_from``):
    the ``setting=`` value in its declaring statement, or ``None`` for a ``connections.toml`` entry,
    recorded in ``toml_targets`` instead. A setting the statement does not spell as a literal leaves
    the site empty, which reports the referrer unresolved (BACKLOG #5966)."""
    table = registry.inbound if ref.referrer_kind == "inbound" else registry.outbound
    conn = table.get(ref.referrer)
    if conn is None:
        return [], False
    if conn.source_line is not None and conn.source_file:
        span = _statement_span(conn.source_file, conn.source_line)
        if span is None:
            return [], False
        binding = _keyword_value_positions(
            sources, conn.source_file, span, old, setting, ref.referrer_kind, in_spec=True
        )
        return [_Site(conn.source_file, span, binding)], True
    if conn.source_file and _is_connections_toml(conn.source_file):
        if not isinstance(conn.spec.settings.get(setting), str):
            # An env() table whose default names the target holds no literal to rewrite; left to
            # the file-wide toml check, a sibling entry's literal edit would hide it (BACKLOG #5966).
            return [], False
        key = (conn.source_file, ref.referrer_kind, ("settings", setting))
        toml_targets.setdefault(key, []).append(ref)
        return None
    return [], False


def _scanned_referrers(
    registry: Registry,
    indexed: list[Reference],
    target_kind: str,
    old: str,
    sources: SourceCache,
) -> list[tuple[Reference, tuple[list[_Site], bool]]]:
    """The handlers (for an outbound or inbound), routers (for a handler) or both (for a table) the
    reverse index has no edge from, whose role scan still finds ``old`` in a referent role: a name a helper returns
    (``Send(_route("ADT"), msg)``), one read out of a module table, and other forms the wiring
    graph does not follow. Left out, their literal would keep the old name while the plan reported
    success (BACKLOG #5980); taken in, each is rewritten or reported unresolved like any other.
    Each comes with its sites, so the plan does not scan it twice."""
    out: list[tuple[Reference, tuple[list[_Site], bool]]] = []
    # A Send names a pass-through inbound when one has the name, else an outbound (the runtime
    # resolves it that way), so a handler's Send literal is a referent of only one of the two. A
    # Loopback or any other inbound is no Send target at all.
    is_pt = old in registry.passthrough_inbounds()
    if (target_kind == "inbound" and not is_pt) or (target_kind == "outbound" and is_pt):
        return out
    for kind in _SCANNED_REFERRER_KINDS.get(target_kind, ()):
        known = {ref.referrer for ref in indexed if ref.referrer_kind == kind}
        table = _table(registry, kind)
        for name in sorted(set(table) - known):
            roots = [table[name]]
            if kind == "handler" and name in registry.handler_accepts:
                roots.append(registry.handler_accepts[name])
            if not any(_may_read(root, old, sources) for root in roots):
                continue
            ref = Reference(kind, name, target_kind, old)
            held: list[bool] = []
            opaque: list[bool] = []
            # A router or handler never takes the connections.toml branch, so no toml target is lost.
            found = _referrer_sites(registry, ref, old, target_kind, sources, {}, held, opaque)
            if found is not None and (held or any(site.rewritable for site in found[0])):
                out.append((ref, found))
            elif opaque and any(_captures(root, old) for root in roots):
                # It holds a container with the name and a role reads a value in a form the scan
                # does not follow (enumerate, a tuple index): reported, never left on the old name.
                # A container no role could be reading it through (a label dict beside a literal
                # Send) is not a referent, so it is left.
                out.append((ref, ([], False)))
    return out


def _spells_keyword(sources: SourceCache, file: str, span: _Span, old: str) -> bool:
    """Whether a call inside ``span`` passes a keyword named ``old`` (``dict(OB_X=1)``,
    ``out.update(OB_X=1)``): a dict keyed by it names ``old`` with no string literal, so the
    function is scanned, and a role reading it is unfollowed (BACKLOG #5980)."""
    parsed = sources.parse(file) if old.isidentifier() else None
    if parsed is None or not any(old in line for line in parsed[1][span.start - 1 : span.end]):
        return False
    return any(
        isinstance(node, ast.keyword)
        and node.arg == old
        and span.start <= getattr(node, "lineno", 0) <= span.end
        for node in ast.walk(parsed[0])
    )


#: The code kinds that may name a target of each kind without an index edge: a handler sends to
#: an outbound or a pass-through inbound, a router returns a handler, and either reads a table.
_SCANNED_REFERRER_KINDS: dict[str, tuple[str, ...]] = {
    "outbound": ("handler",),
    "inbound": ("handler",),
    "handler": ("router",),
    **dict.fromkeys(_TABLE_KINDS, ("router", "handler")),
}


def _captures(fn: object, old: str) -> bool:
    """Whether a function ``fn`` reaches captures a value holding ``old``, as a value or an
    element."""
    return any(
        _holds_either(captured.value, old)
        for func in reached_functions(fn)
        for captured in captured_values(func, func.__module__)
    )


def _may_read(fn: object, old: str, sources: SourceCache) -> bool:
    """Whether ``fn`` could read ``old`` at all: one of the functions it reaches spells it inside
    its own lines, or captures a value holding it. A cheap gate before the full role scan, which
    would otherwise run on every handler of a large config. A function whose source cannot be
    located is scanned."""
    for func in reached_functions(fn):
        file, span = _fn_span(func)
        if file is None or span is None:
            return True
        if (
            any(span.start <= line <= span.end for line, _col in sources.occurrences(file, old))
            or _spells_keyword(sources, file, span, old)
        ) or any(
            _holds_either(captured.value, old)
            for captured in captured_values(func, func.__module__)
        ):
            return True
    return False


def _accessor_positions(
    sources: SourceCache, file: str, span: _Span, old: str, table_kind: str
) -> set[tuple[int, int]]:
    """The positions in ``span`` where ``old`` is passed to ``table_kind``'s accessor."""
    return {
        pos
        for pos, kind in sources.occurrences(file, old).items()
        if kind == table_kind and span.start <= pos[0] <= span.end
    }


def _default_positions(
    sources: SourceCache,
    func: FunctionType,
    file: str,
    span: _Span,
    old: str,
    params: set[str] | None = None,
    elements: frozenset[str] = frozenset(),
) -> set[tuple[int, int]]:
    """The positions of ``old`` written as a default argument in ``func``'s own signature
    (``def _lookup(code, table="diets")``), which the function reads as a captured value; with
    ``params`` (read for their value) and ``elements`` (iterated), only the defaults of those
    parameters, and only the parts of each a role reads:
    its value, or for a parameter in ``elements``, which the function iterates, its elements (a
    dict default's keys, BACKLOG #5980)."""
    parsed = sources.parse(file)
    if parsed is None:
        return set()
    out: set[tuple[int, int]] = set()
    for node in ast.walk(parsed[0]):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        if not span.start <= node.lineno <= span.end:
            continue
        if not isinstance(node, ast.Lambda) and node.name != func.__name__:
            continue
        if params is not None and isinstance(node, ast.Lambda) != (func.__name__ == "<lambda>"):
            # A lambda nested in the function is not the function: its parameter is another.
            continue
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        # Defaults fill the last positional parameters; kw_defaults pair one-to-one with kwonlyargs.
        pairs = [
            *zip(positional[len(positional) - len(args.defaults) :], args.defaults, strict=True),
            *(
                (a, d)
                for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True)
                if d is not None
            ),
        ]
        if params is None:
            consts = [c for _a, d in pairs for c in ast.walk(d) if isinstance(c, ast.Constant)]
        else:
            flow = _Flow()
            for a, d in pairs:
                if a.arg in elements:
                    _carried_elements(d, {}, set(), flow)
                if a.arg in params:
                    _carried(d, {}, set(), flow)
            consts = flow.consts
        out |= {sources.position(file, c) for c in consts if c.value == old}
    return out


# --- referent roles (BACKLOG #5980) -------------------------------------------

#: Calls that hand back their first argument's elements, so a name inside it is still the value.
_COPY_CALLS = frozenset({"list", "tuple", "set", "frozenset", "sorted", "reversed"})

#: Builtins that, called with no argument, build an empty container.
_EMPTY_CONSTRUCTORS = frozenset({"list", "tuple", "set", "frozenset", "dict"})

#: The keyword each table accessor takes its table name under (``code_set(name="diets")``).
_ACCESSOR_NAME_PARAMS = {
    "code_set": "name",
    "reference": "name",
    "db_lookup": "connection",
    "fhir_lookup": "connection",
}

#: Methods through which a local list, set or dict collects names (``handlers.append("h")``,
#: ``out.update(TARGETS)``) and return nothing, so their receiver's read does not depend on its
#: value. ``setdefault`` also fills a dict, but returns a value from it.
_COLLECTOR_METHODS = frozenset({"append", "extend", "add", "insert", "update"})

#: A call a role reads, as ``(spelling, form)``: the callee as written (``pick``, ``_mod.pick``, or
#: :data:`_OPAQUE_CALLEE` for one the scan cannot name), and ``"call"`` for a helper call,
#: ``"empty"`` for a zero-argument ``set()``-like call, ``"copy"`` for a copying ``list(x)``-like
#: call.
_Callee = tuple[str, str]

#: The spelling of a call no name resolves: a method on a value, a computed callee, or a local
#: collector filled in a form the scan does not pair.
_OPAQUE_CALLEE = "<opaque>"

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)

_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)

_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda

#: A ``(line, char col)`` source position, as :meth:`SourceCache.position` gives it.
_Pos = tuple[int, int]

#: A node's span, ``(line, col, end line, end col)`` in the AST's own offsets: a read is matched by
#: where it sits, never by ``id()``, since the readers of a binding are found in a parse of the
#: plan's resolved path, which need not be the parse the role scan read (a path differing in case,
#: or through a link).
_Key = tuple[int, int, int, int]


def _key(node: ast.AST) -> _Key:
    """``node``'s :data:`_Key`; a synthetic node the scan builds has none and reads as ``(0,)*4``."""
    return (
        getattr(node, "lineno", 0),
        getattr(node, "col_offset", 0),
        getattr(node, "end_lineno", 0) or 0,
        getattr(node, "end_col_offset", 0) or 0,
    )


@dataclass
class _Flow:
    """What one function's role expressions are made of: the string constants they carry, and the
    names they read them through that the function does not bind itself -- its own parameters,
    module globals, module attributes, and the helpers whose return value they take."""

    params: frozenset[str] = frozenset()
    modules: frozenset[str] = frozenset()
    # A pass-through helper's parameters that reach only its return value: a call to it carries
    # those arguments only where the call itself is carried into a role.
    passes: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    # The pass-through parameters a helper iterates, so a call's argument there carries elements.
    iter_passes: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    consts: list[ast.Constant] = field(default_factory=list)
    # Names read for their value, and names read for their elements (iterated): a dict's elements
    # are its keys, its value is read through its values (BACKLOG #5980).
    unbound: set[str] = field(default_factory=set)
    iterated: set[str] = field(default_factory=set)
    attrs: set[str] = field(default_factory=set)
    iter_attrs: set[str] = field(default_factory=set)
    calls: set[str] = field(default_factory=set)
    # Every call a role reads the return or the elements of, as a :data:`_Callee`: unless the
    # callee resolves to a scanned function (or, for a copying or empty-constructor call, to the
    # builtin itself), it carries a value the scan never sees (BACKLOG #5980).
    unfollowable: set[_Callee] = field(default_factory=set)
    # The helpers whose return value a role iterates.
    iter_calls: set[str] = field(default_factory=set)
    # The keys of the name and attribute nodes the flow read.
    read: set[_Key] = field(default_factory=set)
    # A role takes the elements of a value read out of a table (``for d in ROUTES[kind]``). The
    # table's values are carried, which is right for a list or a name; for an inner dict its keys
    # are the elements and its values are not, so such a table is checked by name (``nested``,
    # ``nested_attrs``), and one the scan cannot name or see (``unfollowed``) leaves its referrer
    # unresolved (BACKLOG #5980).
    nested: set[str] = field(default_factory=set)
    nested_attrs: set[str] = field(default_factory=set)
    unfollowed: bool = False

    def is_empty(self) -> bool:
        """Whether the flow carried no value: no constant, name, attribute or helper return."""
        return not any(
            (
                self.consts,
                self.unbound,
                self.iterated,
                self.attrs,
                self.iter_attrs,
                self.calls,
                self.iter_calls,
            )
        )


def _role_flow(params: frozenset[str], role: _Role) -> _Flow:
    """A fresh :class:`_Flow` over ``params`` that follows ``role``'s module names and
    pass-through helpers."""
    return _Flow(
        params=params, modules=role.names.modules, passes=role.passes, iter_passes=role.iter_passes
    )


@dataclass
class _Scan:
    """One reached function's referent positions, the module names (bare, and as attributes of a
    module) its roles read, and the parameters (as ``(index, name)``, index -1 for keyword-only)
    whose value reaches a role. ``passes`` are the parameters whose value reaches only this
    function's return value, which an argument fills only where the call is itself in a role."""

    positions: set[tuple[int, int]]
    globals: set[str]
    attrs: set[str]
    calls: set[str]
    slots: set[tuple[int, str]]
    passes: set[tuple[int, str]] = field(default_factory=set)
    iter_calls: set[str] = field(default_factory=set)
    # The calls a role reads that carry a value unless they resolve to what the scan follows.
    unfollowable: set[_Callee] = field(default_factory=set)
    # The names a function nested in this one binds and calls: such a call never reaches the
    # module function of that name.
    nested_locals: frozenset[str] = frozenset()
    # The same, for what a role reads through its elements (a loop, a comprehension, list(...)).
    iter_globals: set[str] = field(default_factory=set)
    iter_attrs: set[str] = field(default_factory=set)
    iter_slots: set[tuple[int, str]] = field(default_factory=set)
    iter_passes: set[tuple[int, str]] = field(default_factory=set)
    # The ids of the reads in the body that a role takes, or that do not depend on the value; and
    # whether a local carries a rewritten literal into some other read.
    reads: frozenset[_Key] = frozenset()
    unsafe: bool = False
    # The referent positions this function hands back as its return value.
    returned: set[tuple[int, int]] = field(default_factory=set)
    # A parameter whose value reaches a role but is also read elsewhere (a log line, a comparison)
    # gives no role slot, so a caller's argument there is not rewritten. A literal argument in the
    # caller's own lines is still counted; one reached through a module name, a module attribute
    # or a helper's return is not, so these record what such an argument reads: whether it carries
    # the old name or a helper's return (``tainted``), and the module names and attributes it
    # reads, whose bound values the caller checks (BACKLOG #5980).
    taints: set[tuple[int, str]] = field(default_factory=set)
    tainted: bool = False
    taint_globals: set[str] = field(default_factory=set)
    taint_attrs: set[str] = field(default_factory=set)
    # A role takes the elements of a value read out of a table (:attr:`_Flow.unfollowed`), and the
    # module names and attributes read that way.
    unfollowed: bool = False
    nested: set[str] = field(default_factory=set)
    nested_attrs: set[str] = field(default_factory=set)
    # A role read the scan cannot follow to any value: a name bound in a form it does not track
    # (``for _i, d in enumerate(DESTS)``), or an expression that carries nothing (``p[1]``).
    opaque: bool = False


@dataclass(frozen=True)
class _Names:
    """How one config module spells what the role scan matches by name: ``Send`` and any alias it
    is imported under, the table accessors it imports under an alias (``code_set as cs``, mapped to
    the accessor's own name), and the modules it imports (so ``_shared.label(...)`` is a helper call
    while ``LABELS.get(...)`` is a method)."""

    send: frozenset[str]
    modules: frozenset[str]
    accessors: Mapping[str, str] = field(default_factory=dict)


def _module_names(sources: SourceCache, file: str) -> _Names:
    parsed = sources.parse(file)
    send = {"Send"}
    modules: set[str] = set()
    accessors: dict[str, str] = {}
    for node in ast.walk(parsed[0]) if parsed is not None else ():
        if isinstance(node, ast.ImportFrom):
            send |= {a.asname for a in node.names if a.name == "Send" and a.asname}
            accessors |= {
                a.asname: a.name for a in node.names if a.name in _TABLE_ACCESSORS and a.asname
            }
        elif isinstance(node, ast.Import):
            modules |= {a.asname or a.name.split(".")[0] for a in node.names}
    return _Names(frozenset(send), frozenset(modules), accessors)


def _helper_name(func: ast.expr, modules: frozenset[str]) -> str | None:
    """The config helper a call reaches by name: ``helper(...)`` or ``module.helper(...)`` -- never
    a method on a value, whose name says nothing about which function runs."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return func.attr if func.value.id in modules else None
    return None


def _scan_referrer(
    sources: SourceCache,
    funcs: list[tuple[int, FunctionType, str, _Span]],
    old: str,
    referrer_kind: str,
    table_kind: str | None,
) -> list[_Scan]:
    """Scan each reached function of one referrer for the literals equal to ``old`` in a referent
    role: a ``Send()`` target for a handler, a returned name for a router, the accessor's first
    argument for a table rename, the return value of a helper whose result one of those reads, and
    an argument passed to a helper parameter that reaches one. Helpers feed each other, so the scan
    runs until neither the helpers read for their return value nor their role parameters grow."""
    # What does not change between passes is read once: a function's locals, its module's
    # names, and its reads that do not depend on the value.
    prepared = [
        (
            depth,
            func,
            file,
            span,
            node,
            _local_values(node) if node is not None else {},
            names,
            _value_agnostic_reads(_body(node)) if node is not None else set(),
        )
        for depth, func, file, span in funcs
        for node in (_function_node(sources, file, span, func),)
        for names in (_module_names(sources, file),)
    ]
    send = table_kind is None and referrer_kind == "handler"
    returns: set[str] = set()
    iter_returns: set[str] = set()
    # helper name -> its role parameters: read for their value, then read for their elements; and
    # its pass-through parameters, the same two ways.
    maps: dict[str, dict[str, set[tuple[int, str]]]] = {
        key: {} for key in ("slots", "iter_slots", "passes", "iter_passes", "taints")
    }
    while True:
        scans: list[_Scan] = []
        for depth, func, file, span, node, values, names, agnostic in prepared:
            # The engine iterates a router's return, so a dict it returns names its keys; a
            # helper whose return a role iterates is read the same way.
            if depth == 0:
                give_back = False
                iterate = referrer_kind == "router" and table_kind is None
            else:
                give_back = func.__name__ in returns
                iterate = func.__name__ in iter_returns
            role = _Role(
                send,
                give_back,
                table_kind,
                names=names,
                iterate_returns=iterate,
                **maps,
            )
            scans.append(_scan_function(sources, file, span, node, values, old, role, agnostic))
        new_returns = returns | {name for scan in scans for name in scan.calls}
        new_iter_returns = iter_returns | {name for scan in scans for name in scan.iter_calls}
        new_maps = {key: {name: set(found) for name, found in m.items()} for key, m in maps.items()}
        for (depth, func, *_rest), scan in zip(prepared, scans, strict=True):
            for key, target in new_maps.items():
                # The referrer's own return is no helper's, so it gives no call a pass-through.
                params: set[tuple[int, str]] = getattr(scan, key)
                if params and (depth > 0 or key in ("slots", "iter_slots")):
                    target.setdefault(func.__name__, set()).update(params)
        # All of them only grow and are bounded by the helpers' names and parameters, so this ends.
        if new_returns == returns and new_iter_returns == iter_returns and new_maps == maps:
            return scans
        returns, iter_returns, maps = new_returns, new_iter_returns, new_maps


@dataclass(frozen=True)
class _Role:
    """Which referent roles one function is scanned for (see :func:`_scan_referrer`)."""

    send: bool
    give_back: bool
    accessor: str | None
    names: _Names
    slots: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    passes: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    iter_slots: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    iter_passes: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    # The parameters whose value reaches a role but is also read elsewhere (``_Scan.taints``).
    taints: Mapping[str, set[tuple[int, str]]] = field(default_factory=dict)
    iterate_returns: bool = False


def _function_node(
    sources: SourceCache, file: str, span: _Span, func: FunctionType
) -> _FunctionNode | None:
    """The ``def`` (or lambda) node for ``func``: a ``def`` of its name inside ``span``, or a lambda
    on the line its code starts on, so a lambda in a decorated function's body is never taken for a
    predicate written in the decorator."""
    parsed = sources.parse(file)
    if parsed is None:
        return None
    if func.__name__ == "<lambda>":
        line = func.__code__.co_firstlineno
        return next(
            (n for n in ast.walk(parsed[0]) if isinstance(n, ast.Lambda) and n.lineno == line),
            None,
        )
    return next(
        (
            n
            for n in ast.walk(parsed[0])
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name == func.__name__
            and span.start <= n.lineno <= span.end
        ),
        None,
    )


def _scan_function(
    sources: SourceCache,
    file: str,
    span: _Span,
    node: _FunctionNode | None,
    values: Mapping[str, list[ast.expr]],
    old: str,
    role: _Role,
    agnostic: set[_Key],
) -> _Scan:
    """The referent literals in ``node``'s body, per :func:`_scan_referrer`'s roles.
    ``agnostic`` holds :func:`_value_agnostic_reads` of the body. A call in a
    nested function or lambda counts (``key=lambda k: code_set("t").get(k)``); a nested function's
    return value does not, since it is not this function's."""
    if node is None:
        return _Scan(set(), set(), set(), set(), set())
    args = node.args
    positional = [a.arg for a in (*args.posonlyargs, *args.args)]
    keyword_only = {a.arg for a in args.kwonlyargs}
    params = frozenset(positional) | keyword_only
    # Two flows: what reaches a role inside this function (``sink``), and what reaches only its
    # return value (``back``). A parameter in ``sink`` makes every call's argument a referent; one
    # only in ``back`` does so only for a call that is itself carried into a role (BACKLOG #5980).
    sink = _role_flow(params, role)
    back = _role_flow(params, role)
    returned: list[ast.expr] = []
    if role.give_back or role.iterate_returns:
        if isinstance(node, ast.Lambda):
            returned.append(node.body)
        returned.extend(
            child.value
            for child in _own_nodes(node)
            if isinstance(child, (ast.Return, ast.Yield, ast.YieldFrom)) and child.value is not None
        )
    taint = _role_flow(params, role)
    body = _body(node)
    roots: list[ast.expr] = []
    for stmt in body:
        for child in ast.walk(stmt):
            if isinstance(child, ast.Call):
                for root in _call_roots(child, role):
                    roots.append(root)
                    _carried(root, values, set(), sink)
                if not role.taints:
                    continue
                helper = _helper_name(child.func, role.names.modules) or ""
                for arg in _slot_arguments(child, role.taints.get(helper, ())):
                    _carried(arg, values, set(), taint)
                    _carried_elements(arg, values, set(), taint)
    for root in returned:
        roots.append(root)
        if role.iterate_returns:
            _carried_elements(root, values, set(), back)
        if role.give_back:
            _carried(root, values, set(), back)
    stored = {
        child.id
        for child in _own_nodes(node)
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
    }
    role_reads = sink.unbound | sink.iterated | back.unbound | back.iterated
    opaque = bool((role_reads & stored) - set(values) - params) or any(
        _carries_nothing(root, values, params, role) for root in roots
    )

    def in_span(consts: list[ast.Constant]) -> set[_Pos]:
        return {
            pos
            for const in consts
            if const.value == old
            and span.start <= (pos := sources.position(file, const))[0] <= span.end
        }

    returned_positions = in_span(back.consts)
    positions = in_span(sink.consts) | returned_positions
    # A name a role reads may also be read elsewhere -- in a comparison, a log line, a lookup.
    # Rewriting its value changes that read too, so such a name gives no role (BACKLOG #5980).
    reads = sink.read | back.read | agnostic
    loose = {
        child.id
        for stmt in body
        for child in ast.walk(stmt)
        if isinstance(child, ast.Name)
        and isinstance(child.ctx, ast.Load)
        and _key(child) not in reads
    }
    # A local carrying a rewritten literal into a loose read: the referrer is unresolved. A
    # parameter read loosely is no role slot, so a caller's argument for it stays counted.
    unsafe = False
    role_names = sink.unbound | sink.iterated | back.unbound | back.iterated
    role_attrs = sink.attrs | sink.iter_attrs | back.attrs | back.iter_attrs
    role_calls = sink.calls | back.calls
    for name in loose & set(values):
        probe = _Flow(params=params, modules=role.names.modules)
        ref = ast.Name(id=name, ctx=ast.Load())
        _carried(ref, values, set(), probe)
        _carried_elements(ref, values, set(), probe)
        # Its value is rewritten through a literal it carries, or through what it copies: a
        # parameter, a module name or a helper's return that a role here reads as well.
        unsafe = (
            unsafe
            or any(c.value == old and sources.position(file, c) in positions for c in probe.consts)
            or bool(
                (probe.unbound | probe.iterated) & role_names
                or (probe.attrs | probe.iter_attrs) & role_attrs
                or probe.calls & role_calls
            )
        )

    def slots_of(unbound: set[str]) -> set[tuple[int, str]]:
        unbound = unbound - loose
        found = {(positional.index(p), p) for p in unbound if p in positional}
        return found | {(-1, p) for p in unbound if p in keyword_only}

    own_slots = slots_of(sink.unbound)
    own_iter_slots = slots_of(sink.iterated)
    # A parameter a role reads and something else reads too, or one a caller's tainted argument
    # is handed on through: its callers' arguments there are checked, never rewritten.
    taint_params = (role_reads & loose & params) | ((taint.unbound | taint.iterated) & params)
    taints = {(positional.index(p), p) for p in taint_params if p in positional} | {
        (-1, p) for p in taint_params if p in keyword_only
    }
    return _Scan(
        positions,
        (sink.unbound | back.unbound) - params,
        sink.attrs | back.attrs,
        sink.calls | back.calls,
        own_slots,
        slots_of(back.unbound) - own_slots,
        iter_calls=sink.iter_calls | back.iter_calls,
        unfollowable=sink.unfollowable | back.unfollowable,
        nested_locals=_nested_locals(node),
        iter_globals=(sink.iterated | back.iterated) - params,
        iter_attrs=sink.iter_attrs | back.iter_attrs,
        iter_slots=own_iter_slots,
        iter_passes=slots_of(back.iterated) - own_iter_slots,
        reads=frozenset(reads),
        unsafe=unsafe,
        returned=returned_positions,
        taints=taints,
        tainted=any(c.value == old for c in taint.consts) or bool(taint.calls | taint.iter_calls),
        taint_globals=(taint.unbound | taint.iterated) - params,
        taint_attrs=taint.attrs | taint.iter_attrs,
        opaque=opaque or sink.unfollowed or back.unfollowed,
        unfollowed=sink.unfollowed or back.unfollowed,
        nested=(sink.nested | back.nested) - params,
        nested_attrs=sink.nested_attrs | back.nested_attrs,
    )


def _nested_locals(node: _FunctionNode) -> frozenset[str]:
    """The names a function, lambda or comprehension nested in ``node`` binds (a parameter, an
    assignment, an import, an ``except ... as``, a nested def or class, a match capture) and
    calls inside itself."""
    out: set[str] = set()
    for inner in ast.walk(node):
        if inner is node or not isinstance(inner, (*_FUNCTION_NODES, *_COMPREHENSIONS)):
            continue
        called = {
            child.func.id
            for child in ast.walk(inner)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
        }
        params: set[str] = set()
        if isinstance(inner, _FUNCTION_NODES):
            args = inner.args
            params = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
            params |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
        children = [child for child in ast.walk(inner) if child is not inner]
        out |= {
            name
            for name in called
            if name in params or any(_binds(child, name) for child in children)
        }
    return frozenset(out)


def _carries_nothing(
    root: ast.expr, values: Mapping[str, list[ast.expr]], params: frozenset[str], role: _Role
) -> bool:
    """Whether a role expression reads a value the scan cannot follow: it carries no constant,
    name, attribute or helper return (``p[1]`` over ``.items()`` pairs, an f-string). A literal
    that names nothing (a router's filtering ``return None`` or ``return []``) reads nothing, so
    it is followed."""
    if not any(
        isinstance(n, (ast.Name, ast.Attribute, ast.Call, ast.Subscript, ast.JoinedStr))
        for n in ast.walk(root)
    ):
        return False
    probe = _role_flow(params, role)
    _carried(root, values, set(), probe)
    return probe.is_empty()


def _body(node: _FunctionNode) -> list[ast.AST]:
    """The statements (or, for a lambda, the expression) a function's body evaluates."""
    return [node.body] if isinstance(node, ast.Lambda) else list(node.body)


def _value_agnostic_reads(body: Iterable[ast.AST]) -> set[_Key]:
    """The keys of the name and attribute reads in ``body`` whose result does not depend on which
    string the name holds: a truth test (``if names:``, ``not names``, a comprehension's ``if``),
    ``isinstance()``/``bool()``, an ``is None`` check, and the receiver of a list or set collector
    (``names.append("h")``). ``len()`` is not one: a string's length is the name's."""
    out: set[_Key] = set()
    parents: dict[int, ast.AST] = {}
    for stmt in body:
        for holder in ast.walk(stmt):
            for child in ast.iter_child_nodes(holder):
                parents[id(child)] = holder

    def tested(node: ast.AST) -> bool:
        parent = parents.get(id(node))
        if isinstance(parent, (ast.If, ast.While, ast.IfExp, ast.Assert)):
            return parent.test is node
        if isinstance(parent, ast.comprehension):
            return node in parent.ifs
        if isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.Not):
            return True
        if isinstance(parent, ast.BoolOp):
            return tested(parent)
        return False

    for stmt in body:
        for node in ast.walk(stmt):
            if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(
                node.ctx, ast.Load
            ):
                continue
            parent = parents.get(id(node))
            if (
                tested(node)
                or (
                    isinstance(parent, ast.Call)
                    and isinstance(parent.func, ast.Name)
                    and parent.func.id in ("isinstance", "bool")
                    and node in parent.args
                )
                or (
                    isinstance(parent, ast.Compare)
                    and all(isinstance(op, (ast.Is, ast.IsNot)) for op in parent.ops)
                    and all(
                        isinstance(c, ast.Constant) and c.value is None
                        for c in (parent.left, *parent.comparators)
                        if c is not node
                    )
                )
                or (
                    isinstance(parent, ast.Attribute)
                    and isinstance(call := parents.get(id(parent)), ast.Call)
                    and (
                        parent.attr in _COLLECTOR_METHODS
                        # out.setdefault(k, v) as a statement: what it returns is never read.
                        or parent.attr == "setdefault"
                        and isinstance(parents.get(id(call)), ast.Expr)
                    )
                )
            ):
                out.add(_key(node))
    return out


def _call_roots(call: ast.Call, role: _Role) -> list[ast.expr]:
    """The arguments ``call`` reads as a referent name: a ``Send()`` target, a table accessor's
    first argument, or an argument bound to a helper parameter that reaches a role."""
    out: list[ast.expr] = []
    called = _call_name(call.func)
    if role.send and called in role.names.send:
        target = _first_or_keyword(call, "to")
        if target is not None:
            out.append(target)
    accessor = role.names.accessors.get(called or "", called)
    if (
        role.accessor is not None
        and accessor is not None
        and _TABLE_ACCESSORS.get(accessor) == role.accessor
        and (table := _first_or_keyword(call, _ACCESSOR_NAME_PARAMS[accessor])) is not None
    ):
        out.append(table)
    helper = _helper_name(call.func, role.names.modules) or ""
    out.extend(_slot_arguments(call, role.slots.get(helper, ())))
    # A parameter the helper iterates takes the argument's elements (a dict's keys).
    out.extend(_elements(arg) for arg in _slot_arguments(call, role.iter_slots.get(helper, ())))
    return out


def _elements(expr: ast.expr) -> ast.Starred:
    """A marker for "the elements of ``expr``", as ``*expr`` reads them: :func:`_carried` takes a
    starred value through :func:`_carried_elements`."""
    return ast.Starred(value=expr, ctx=ast.Load())


def _first_or_keyword(call: ast.Call, keyword: str) -> ast.expr | None:
    """``call``'s first positional argument, or its ``keyword=`` value when it has none."""
    if call.args:
        first = call.args[0]
        return None if isinstance(first, ast.Starred) else first
    return next((kw.value for kw in call.keywords if kw.arg == keyword), None)


def _own_nodes(scope: _FunctionNode) -> Iterator[ast.AST]:
    """The nodes a function evaluates itself: a nested function's or class's body is not one, while
    a nested function's decorators and defaults are."""
    stack: list[ast.AST] = [scope.body] if isinstance(scope, ast.Lambda) else list(scope.body)
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, _FUNCTION_NODES):
            if not isinstance(node, ast.Lambda):
                stack.extend(node.decorator_list)
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
        elif not isinstance(node, ast.ClassDef):
            stack.extend(ast.iter_child_nodes(node))


def _local_values(scope: _FunctionNode) -> dict[str, list[ast.expr]]:
    """The values each local name of a function is given: assigned (a tuple target paired with a
    tuple value), extended with a list (``names += ["h"]``), taken in turn from a ``for`` or
    comprehension iterable, or collected through a list or set method. Flow-insensitive: every
    value a name is ever given counts."""
    values: dict[str, list[ast.expr]] = {}
    # A name the function does not bind is a module global: filled in place
    # (``TARGETS.append(...)``), it is read both as the global and for what it is filled with.
    args = scope.args
    own = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    own |= {a.arg for a in (args.vararg, args.kwarg) if a is not None} | {
        node.id
        for node in _own_nodes(scope)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    }

    def untracked(target: ast.expr) -> None:
        # A value the scan does not pair with its role (a subscript store, ``dest += suffix``):
        # read in a role, it is an unfollowed call, so the referrer is unresolved (BACKLOG #5980).
        if isinstance(target, ast.Subscript):
            target = target.value
        if isinstance(target, ast.Name):
            marker = ast.Call(
                func=ast.Name(id=_OPAQUE_CALLEE, ctx=ast.Load()), args=[], keywords=[]
            )
            values.setdefault(target.id, []).append(marker)

    def stores(target: ast.expr) -> None:
        # Every subscript a target stores into, nested in a tuple or list target too.
        for sub in ast.walk(target):
            if isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Store):
                untracked(sub)

    for node in _own_nodes(scope):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                stores(target)
                _bind(target, node.value, values, element=False)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if node.value is not None:
                stores(node.target)
                _bind(node.target, node.value, values, element=False)
        elif isinstance(node, ast.AugAssign):
            # names += ["h"] extends a list, and out |= other unions a set or merges a dict; any
            # other += may build a string, whose parts are not the name, so it is not tracked.
            extends = isinstance(node.op, ast.Add) and isinstance(node.value, (ast.List, ast.Tuple))
            if isinstance(node.target, ast.Subscript) or (
                isinstance(node.op, ast.Add) and not extends
            ):
                untracked(node.target)
            elif extends or (
                isinstance(node.op, (ast.BitOr, ast.BitXor)) and _keys_visible(node.value)
            ):
                _bind(node.target, node.value, values, element=False)
            elif isinstance(node.op, (ast.BitOr, ast.BitXor)):
                untracked(node.target)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            stores(node.target)
            _bind(node.target, node.iter, values, element=True)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.attr in (*_COLLECTOR_METHODS, "setdefault", "__setitem__")
        ):
            name = node.func.value.id
            if name not in own and name not in values:
                # A module global filled in place is read as the global too (the marker), as well
                # as for what it is filled with.
                values[name] = [ast.Name(id=name, ctx=ast.Store())]
            if (
                node.keywords
                or node.func.attr == "__setitem__"
                or any(isinstance(arg, ast.Starred) for arg in node.args)
                # dict.update(pairs) keys the dict by each pair's first item, which the scan does
                # not pair, so only a fill whose keys it can see is followed.
                or node.func.attr == "update"
                and not all(_keys_visible(arg) for arg in node.args)
            ):
                # out.update(OB_X=1) keys a dict by an identifier, which no literal rewrite reaches.
                untracked(node.func.value)
            elif node.func.attr == "setdefault" and node.args:
                # out.setdefault(k, v) keys the dict by k, and its value is v.
                default = node.args[1] if len(node.args) > 1 else ast.Constant(value=None)
                entry = ast.Dict(keys=[node.args[0]], values=[default])
                values.setdefault(name, []).append(entry)
            elif node.func.attr == "update":
                # set.update takes any number of iterables, each checked above.
                values.setdefault(name, []).extend(node.args)
            elif node.args:
                values.setdefault(name, []).append(node.args[-1])
    return values


def _keys_visible(expr: ast.expr) -> bool:
    """Whether the scan sees the keys ``expr`` fills a set or dict with: a dict or set display or
    comprehension, or a ``set(...)``/``frozenset(...)`` copy, none of which yields pairs."""
    return isinstance(expr, (ast.Dict, ast.DictComp, ast.Set, ast.SetComp)) or (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id in ("set", "frozenset")
        and len(expr.args) == 1
        and not expr.keywords
    )


def _bind(
    target: ast.expr, value: ast.expr, values: dict[str, list[ast.expr]], *, element: bool
) -> None:
    """Record ``value`` (or, with ``element``, each element of it) for the names ``target`` binds.
    A tuple target over a value it cannot pair element by element binds nothing, so a name read
    through it stays unresolved rather than taking a sibling's value."""
    if element and isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        for elt in value.elts:
            _bind(target, elt, values, element=False)
        return
    if (
        element
        and isinstance(target, (ast.Tuple, ast.List))
        and len(target.elts) == 2
        and isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and value.func.attr == "items"
        and not value.args
    ):
        # for k, v in d.items(): k takes d's keys and v its values.
        for sub_target, view in zip(target.elts, ("keys", "values"), strict=True):
            method = ast.Attribute(value=value.func.value, attr=view, ctx=ast.Load())
            _bind(sub_target, ast.Call(func=method, args=[], keywords=[]), values, element=True)
        return
    if element and isinstance(target, ast.Name):
        # Taken in turn from any other iterable, the name holds its elements: a dict's keys, never
        # its values (BACKLOG #5980).
        values.setdefault(target.id, []).append(_elements(value))
        return
    if isinstance(target, ast.Name):
        values.setdefault(target.id, []).append(value)
        return
    if (
        not element
        and isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
    ):
        for sub_target, sub_value in zip(target.elts, value.elts, strict=True):
            _bind(sub_target, sub_value, values, element=False)


def _carried(
    expr: ast.expr, values: Mapping[str, list[ast.expr]], seen: set[str], flow: _Flow
) -> None:
    """Add to ``flow`` what ``expr``'s value is made of: a ``str`` constant itself, an element of a
    list, tuple, set or comprehension, a branch of a conditional or a boolean operator, a dict value
    (never its key), a concatenated list, the argument of a copying call, a ``.get()`` default, or a
    value a local name was given. A constant inside a comparison, another call, a string being built
    with ``+`` or an f-string is not carried, since the value there is not the constant."""
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, str):
            flow.consts.append(expr)
    elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        for elt in expr.elts:
            _carried(elt, values, seen, flow)
    elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        _carried(expr.elt, values, seen, flow)
    elif isinstance(expr, ast.Starred):
        _carried_elements(expr.value, values, seen, flow)
    elif isinstance(expr, ast.DictComp):
        _carried(expr.value, values, seen, flow)
    elif isinstance(expr, ast.IfExp):
        _carried(expr.body, values, seen, flow)
        _carried(expr.orelse, values, seen, flow)
    elif isinstance(expr, (ast.BoolOp, ast.Dict)):
        for value in expr.values:
            _carried(value, values, seen, flow)
    elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        # Only a visible list on one side makes this a list concatenation; otherwise it may be a
        # string being built, whose parts are not the name.
        if any(
            isinstance(op, (ast.List, ast.Tuple, ast.ListComp)) for op in (expr.left, expr.right)
        ):
            _carried(expr.left, values, seen, flow)
            _carried(expr.right, values, seen, flow)
    elif isinstance(expr, ast.Subscript):
        # A value read out of a table carries that table's values.
        _carried(expr.value, values, seen, flow)
    elif isinstance(expr, ast.Call):
        _carried_call(expr, values, seen, flow)
    elif isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Store):
        # The marker for a module global filled in place: its own binding is read too.
        flow.unbound.add(expr.id)
    elif isinstance(expr, ast.Name):
        flow.read.add(_key(expr))
        if expr.id not in values or expr.id in flow.params:
            # A parameter (even one reassigned locally) or a module global; the caller sorts which.
            flow.unbound.add(expr.id)
        if expr.id in values and expr.id not in seen:
            seen.add(expr.id)
            for value in values[expr.id]:
                _carried(value, values, seen, flow)
    elif isinstance(expr, ast.Attribute):
        flow.read.add(_key(expr))
        flow.attrs.add(expr.attr)


def _carried_call(
    call: ast.Call, values: Mapping[str, list[ast.expr]], seen: set[str], flow: _Flow
) -> None:
    """A call's share of :func:`_carried`: a copying call or ``.get()``/``.copy()`` passes its
    container through; any other call's return value is recorded as a helper's to scan."""
    called = _call_name(call.func)
    if called in _COPY_CALLS and isinstance(call.func, ast.Name) and call.args:
        # list(d) and sorted(d) build from d's elements, which for a dict are its keys -- when the
        # name is the builtin, which the caller checks.
        flow.unfollowable.add((call.func.id, "copy"))
        _carried_elements(call.args[0], values, seen, flow)
    elif (
        isinstance(call.func, ast.Attribute)
        and called in ("get", "copy")
        and (
            _helper_name(call.func, flow.modules) is None
            # A local or parameter named like a module imported elsewhere in the file is no module.
            or _local_receiver(call.func, values, flow)
        )
    ):
        _carried(call.func.value, values, seen, flow)
        if called == "get" and len(call.args) > 1:
            _carried(call.args[1], values, seen, flow)
    elif (helper := _helper_name(call.func, flow.modules)) is not None:
        flow.calls.add(helper)
        # The builtin set(), list() or dict() builds an empty collector; a config function of that
        # name is still followed through ``calls`` (BACKLOG #5980).
        flow.unfollowable.add(_callee(call))
        # The helper's name is read here for its return value, which is in a role.
        flow.read.add(_key(call.func))
        # This call's value is in a role, so a pass-through helper's argument is too.
        for root in _slot_arguments(call, flow.passes.get(helper, ())):
            _carried(root, values, seen, flow)
        for root in _slot_arguments(call, flow.iter_passes.get(helper, ())):
            _carried_elements(root, values, seen, flow)
    else:
        # A method on a value (``Routes.pick()``, ``TARGET.strip()``) or a computed callee: its
        # name says nothing about which function runs, so a role reading its return over a
        # receiver that carries anything is unfollowed (BACKLOG #5980).
        receiver = call.func.value if isinstance(call.func, ast.Attribute) else call.func
        probe = _Flow(params=flow.params, modules=flow.modules)
        _carried(receiver, values, set(seen), probe)
        if not probe.is_empty():
            flow.unfollowable.add((_OPAQUE_CALLEE, "call"))


def _local_receiver(func: ast.expr, values: Mapping[str, list[ast.expr]], flow: _Flow) -> bool:
    """Whether ``func`` is a method on a name the function binds itself: a parameter, or a local
    with a value. A module global filled in place has values too, but carries the global marker
    (a ``Store`` name), so a config module named that way stays a module."""
    if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
        return False
    name = func.value.id
    if name in flow.params:
        return True
    given = values.get(name, ())
    return bool(given) and not any(
        isinstance(v, ast.Name) and isinstance(v.ctx, ast.Store) for v in given
    )


def _callee(call: ast.Call) -> _Callee:
    """The :data:`_Callee` of a helper call (``helper(...)`` or ``module.helper(...)``)."""
    return ast.unparse(call.func), "empty" if _is_empty_constructor(call) else "call"


def _followed_callee(
    func: FunctionType, callee: _Callee, reached_ids: set[int], nested_locals: frozenset[str]
) -> bool:
    """Whether a call ``func`` makes in a role reads only what the scan follows: the callee
    resolves, through ``func``'s closure, its globals or the builtins (and a module's own
    ``__dict__`` for ``module.helper``), to a reached function of the name the scan matched it by;
    or, for an empty-constructor or copying call, to the builtin itself. Anything else -- a name
    ``func`` binds, a name in ``nested_locals`` (one a nested function binds and calls), a builtin,
    a function from outside the config, an empty cell -- is unfollowed (BACKLOG #5980)."""
    spelling, form = callee
    parts = spelling.split(".")
    if len(parts) > 2 or not all(part.isidentifier() for part in parts):
        return False
    code = func.__code__
    if parts[0] in code.co_varnames or parts[0] in code.co_cellvars or parts[0] in nested_locals:
        return False
    missing = object()
    obj: object
    if parts[0] in code.co_freevars:
        cells = dict(zip(code.co_freevars, func.__closure__ or (), strict=False))
        obj = _cell_value(cells[parts[0]]) if parts[0] in cells else missing
    else:
        obj = func.__globals__.get(parts[0], vars(builtins).get(parts[0], missing))
    if form != "call" and obj is not missing and obj is vars(builtins).get(parts[0]):
        return True
    if form == "copy":
        # A copying call is read through its argument, never followed as a helper.
        return False
    if len(parts) == 2:
        # type() only: isinstance() falls back to obj.__class__, which may be author code.
        obj = obj.__dict__.get(parts[1], missing) if type(obj) is ModuleType else missing
    target = _function_of(obj)
    return target is not None and target.__name__ == parts[-1] and id(target) in reached_ids


def _is_empty_constructor(call: ast.Call) -> bool:
    """Whether ``call`` is a zero-argument ``set()``, ``list()``, ``tuple()``, ``frozenset()`` or
    ``dict()`` by its bare name."""
    return (
        _call_name(call.func) in _EMPTY_CONSTRUCTORS
        and isinstance(call.func, ast.Name)
        and not call.args
        and not call.keywords
    )


def _carried_elements(
    expr: ast.expr, values: Mapping[str, list[ast.expr]], seen: set[str], flow: _Flow
) -> None:
    """Add to ``flow`` what ``expr``'s elements are made of, as a loop, a comprehension, ``*expr``
    or ``list(expr)`` reads them: a dict's keys (never its values), the keys of ``d.keys()``, the
    values of ``d.values()``; a name read this way is recorded as iterated, so its module binding
    is read the same way (BACKLOG #5980). ``d.items()`` yields pairs, which carry no name."""
    if isinstance(expr, ast.Dict):
        for key, value in zip(expr.keys, expr.values, strict=True):
            if key is None:
                # {**other} takes other's keys.
                _carried_elements(value, values, seen, flow)
            else:
                _carried(key, values, seen, flow)
    elif isinstance(expr, ast.DictComp):
        _carried(expr.key, values, seen, flow)
    elif isinstance(expr, ast.IfExp):
        _carried_elements(expr.body, values, seen, flow)
        _carried_elements(expr.orelse, values, seen, flow)
    elif isinstance(expr, ast.BoolOp):
        for value in expr.values:
            _carried_elements(value, values, seen, flow)
    elif isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Store):
        flow.iterated.add(expr.id)
    elif isinstance(expr, ast.Name):
        flow.read.add(_key(expr))
        if expr.id not in values or expr.id in flow.params:
            flow.iterated.add(expr.id)
        # Seen apart from a read for its value, which follows the name separately.
        if expr.id in values and f"*{expr.id}" not in seen:
            seen.add(f"*{expr.id}")
            for value in values[expr.id]:
                _carried_elements(value, values, seen, flow)
    elif isinstance(expr, ast.Attribute):
        flow.read.add(_key(expr))
        flow.iter_attrs.add(expr.attr)
    elif isinstance(expr, ast.Call) and (
        (helper := _helper_name(expr.func, flow.modules)) is not None
        and not (_call_name(expr.func) in _COPY_CALLS and isinstance(expr.func, ast.Name))
        and not (
            _call_name(expr.func) in ("get", "copy") and _local_receiver(expr.func, values, flow)
        )
    ):
        # Before the dict methods, so ``_routes.all()`` is a helper call, not a method.
        # A helper's return taken for its elements: the helper is scanned for its returned
        # elements, and a pass-through argument is iterated with it.
        flow.iter_calls.add(helper)
        flow.unfollowable.add(_callee(expr))
        flow.read.add(_key(expr.func))
        for root in _slot_arguments(
            expr, [*flow.passes.get(helper, ()), *flow.iter_passes.get(helper, ())]
        ):
            _carried_elements(root, values, seen, flow)
    elif isinstance(expr, ast.Subscript) or (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "get"
        and expr.args
    ):
        # The elements of a value read out of a table: carried as the table's values, and the
        # table checked for an inner dict, whose keys would be the elements.
        _carried(expr, values, seen, flow)
        base: ast.expr = expr
        if isinstance(expr, ast.Subscript):
            base = expr.value
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            base = expr.func.value
        # What the table is: module names and attributes are checked by their bound value; a
        # parameter, a helper's return or a local dict holding a dict is not seen, so unfollowed.
        probe = _Flow(params=flow.params, modules=flow.modules)
        _carried(base, values, set(), probe)
        flow.nested |= probe.unbound - flow.params
        flow.nested_attrs |= probe.attrs
        local_inner = any(
            isinstance(node, (ast.Dict, ast.DictComp)) and node is not base
            for node in ast.walk(base)
        ) or any(
            isinstance(node, (ast.Dict, ast.DictComp)) and node is not value
            for name in probe.unbound | {n.id for n in ast.walk(base) if isinstance(n, ast.Name)}
            for value in values.get(name, ())
            for node in ast.walk(value)
        )
        flow.unfollowed = flow.unfollowed or bool(
            probe.unbound & flow.params or probe.calls or local_inner or probe.is_empty()
        )
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and not expr.args:
        if expr.func.attr in ("keys", "copy"):
            # A dict's keys, or a copy of a container, iterate as the container does.
            _carried_elements(expr.func.value, values, seen, flow)
        elif expr.func.attr == "values":
            _carried(expr.func.value, values, seen, flow)
        elif expr.func.attr != "items":
            _carried(expr, values, seen, flow)
    else:
        # A list, a tuple, a set, a comprehension or anything else: its value's parts are its
        # elements.
        _carried(expr, values, seen, flow)


def _slot_arguments(call: ast.Call, slots: Iterable[tuple[int, str]]) -> list[ast.expr]:
    """The arguments ``call`` binds to ``slots``, each ``(index, name)``."""
    out: list[ast.expr] = []
    for index, name in slots:
        if 0 <= index < len(call.args) and not isinstance(call.args[index], ast.Starred):
            out.append(call.args[index])
        else:
            out.extend(kw.value for kw in call.keywords if kw.arg == name)
    return out


def _keyword_value_positions(
    sources: SourceCache,
    file: str,
    span: _Span,
    old: str,
    keyword: str,
    factory: str,
    *,
    in_spec: bool = False,
) -> frozenset[tuple[int, int]]:
    """The ``<keyword>=`` values equal to ``old`` in a connection's declaring statement at ``span``:
    a keyword of the ``factory(...)`` call itself (``inbound``/``outbound``, spelled as
    :func:`_factory_spellings` finds it), an inbound's ``router=``; or, with ``in_spec``, a keyword
    of a call inside that call's ``spec`` argument (an inbound's ``Http(reply_from=...)``, an
    outbound's ``MLLP(reingress_to=...)``, a wrapper around either). The same keyword on any other
    call in the statement (``_transport(router="r")`` as a sibling argument) is another call's
    argument, not the binding, so it is left (BACKLOG #5980, #5966). A spec built outside the statement leaves no
    position, which reports the referrer unresolved."""
    parsed = sources.parse(file)
    if parsed is None:
        return frozenset()
    spelled = _factory_spellings(parsed[0], {factory})
    flow = _Flow()
    for node in ast.walk(parsed[0]):
        if not (
            isinstance(node, ast.Call)
            and span.start <= node.lineno <= span.end
            and _call_name(node.func) in spelled
        ):
            continue
        owners = (
            [
                call
                for arg in _slot_arguments(node, [(1, "spec")])
                for call in ast.walk(arg)
                if isinstance(call, ast.Call)
            ]
            if in_spec
            else [node]
        )
        for owner in owners:
            for kw in owner.keywords:
                if kw.arg == keyword:
                    _carried(kw.value, {}, set(), flow)
    return frozenset(sources.position(file, c) for c in flow.consts if c.value == old)


def _name_argument_position(
    sources: SourceCache, file: str, call: ast.Call, old: str
) -> tuple[int, int] | None:
    """The position of ``call``'s name argument (its first positional, or ``name=``) when it is the
    literal ``old``."""
    arg = _first_or_keyword(call, "name")
    if isinstance(arg, ast.Constant) and arg.value == old:
        return sources.position(file, arg)
    return None


def _definition_positions(
    sources: SourceCache, file: str, calls: list[ast.Call], spelled: set[str], old: str
) -> dict[_Pos, frozenset[_Pos]]:
    """The name argument of each call among ``calls`` spelled as one of ``spelled``
    (:func:`_factory_spellings`), each mapped to the declaring arguments that read it: none for a
    literal, the ``NAME`` argument for a module constant's literal."""
    out: dict[_Pos, frozenset[_Pos]] = {}
    for call in calls:
        if _call_name(call.func) not in spelled:
            continue
        pos = _name_argument_position(sources, file, call, old)
        if pos is not None:
            out.setdefault(pos, frozenset())
            continue
        constant = _module_constant_position(sources, file, call, old)
        if constant is not None:
            literal, arg = constant
            out[literal] = out.get(literal, frozenset()) | {arg}
    return out


def _module_constant_position(
    sources: SourceCache, file: str, call: ast.Call, old: str
) -> tuple[_Pos, _Pos] | None:
    """Where a name argument spelled as a module constant (``outbound(OB_ADT, ...)``) is given
    ``old``: the literal of the module's one top-level ``OB_ADT = "old"``, and the position of the
    argument that reads it. ``None`` when the call is not evaluated in module scope (in a ``def``,
    a class body or a comprehension a parameter or a local may shadow the module's name), or the
    module binds the name any other way or more than once, so the definition counts as not
    located. Who else reads the constant is checked once the referrers are known
    (:func:`_binding_read_only_by_referents`)."""
    arg = _first_or_keyword(call, "name")
    parsed = sources.parse(file)
    if not isinstance(arg, ast.Name) or parsed is None:
        return None
    tree = parsed[0]
    if id(arg) not in _module_scope_ids(tree):
        return None
    bindings = [node for node in ast.walk(tree) if _binds(node, arg.id)]
    if len(bindings) != 1:
        return None
    stmt = next(
        (
            s
            for s in tree.body
            if isinstance(s, ast.Assign) and any(t is bindings[0] for t in s.targets)
        ),
        None,
    )
    if stmt is None or not isinstance(stmt.value, ast.Constant) or stmt.value.value != old:
        return None
    return sources.position(file, stmt.value), sources.position(file, arg)


def _module_scope_ids(tree: ast.Module) -> set[int]:
    """The ids of ``tree``'s nodes evaluated in module scope: a ``def``'s decorators and defaults
    are, its body is not, and nor is a class body or any part of a comprehension."""
    out: set[int] = set()
    stack: list[ast.AST] = list(tree.body)
    while stack:
        node = stack.pop()
        out.add(id(node))
        if isinstance(node, _FUNCTION_NODES):
            if not isinstance(node, ast.Lambda):
                stack.extend(node.decorator_list)
            stack.extend(node.args.defaults)
            stack.extend(d for d in node.args.kw_defaults if d is not None)
        elif isinstance(node, ast.ClassDef):
            stack.extend(node.decorator_list + node.bases + [kw.value for kw in node.keywords])
        elif not isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            stack.extend(ast.iter_child_nodes(node))
    return out


def _binds(node: ast.AST, name: str) -> bool:
    """Whether ``node`` binds ``name`` in some scope, or may (a star import, a ``global``)."""
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.alias):
        return node.name == "*" or (node.asname or node.name.split(".")[0]) == name
    if isinstance(
        node,
        (
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.ExceptHandler,
            ast.MatchAs,
            ast.MatchStar,
        ),
    ):
        return node.name == name
    if isinstance(node, ast.MatchMapping):
        return node.rest == name
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return name in node.names
    return False


def _decorator_positions(
    sources: SourceCache,
    file: str,
    span: _Span,
    fn: object,
    old: str,
    kind: str,
    *,
    registering_only: bool = False,
) -> dict[_Pos, frozenset[_Pos]]:
    """The name argument of the ``@router("old")`` / ``@handler("old")`` call registering ``fn``, or
    of ``router("old")(lambda ...)``: a call spelled ``kind`` or an alias the module imports it
    under, and nothing when there is none, so a stacked decorator's equal argument is never taken
    for the definition's. The function's body is not part of its definition. With
    ``registering_only``, only a literal argument is taken, never a module constant's."""
    import inspect

    parsed = sources.parse(file)
    if parsed is None or not callable(fn):
        return {}
    fn_name = getattr(inspect.unwrap(fn), "__name__", None)
    calls: list[ast.Call] = []
    for node in ast.walk(parsed[0]):
        if not span.start <= getattr(node, "lineno", 0) <= span.end:
            continue
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            calls.extend(d for d in node.decorator_list if isinstance(d, ast.Call))
        elif (
            fn_name == "<lambda>"
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Call)
            and any(isinstance(arg, ast.Lambda) for arg in node.args)
        ):
            calls.append(node.func)
    spelled = _factory_spellings(parsed[0], {kind})
    if registering_only:
        return {
            pos: frozenset()
            for call in calls
            if _call_name(call.func) in spelled
            and (pos := _name_argument_position(sources, file, call, old))
        }
    return _definition_positions(sources, file, calls, spelled, old)


def _factory_spellings(tree: ast.Module, factories: Iterable[str]) -> set[str]:
    """The names a call to one of ``factories`` may be spelled by in ``tree``: each factory's own
    name (``outbound(...)``, ``mf.outbound(...)``) and any alias a ``from`` import binds it to."""
    names = set(factories)
    return names | {
        a.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for a in node.names
        if a.name in names and a.asname
    }


def _call_line_positions(
    sources: SourceCache, file: str, line: int, old: str, kind: str
) -> dict[_Pos, frozenset[_Pos]]:
    """The name argument of the ``inbound("old", …)`` / ``outbound("old", …)`` call on ``line``,
    which may sit inside another call (``_keep(outbound("old", …))``), spelled ``kind`` or an alias
    the module imports it under. A factory reached any other way (``ob = outbound``) is not found,
    so the definition counts as not located rather than guessed among the line's calls."""
    parsed = sources.parse(file)
    if parsed is None:
        return {}
    calls = [n for n in ast.walk(parsed[0]) if isinstance(n, ast.Call) and n.lineno == line]
    return _definition_positions(sources, file, calls, _factory_spellings(parsed[0], {kind}), old)


def _module_binding_sites(
    func: FunctionType,
    old: str,
    table_kind: str | None,
    sources: SourceCache,
    role_names: set[str],
    role_attrs: set[str],
    iter_names: set[str],
    iter_attrs: set[str],
) -> tuple[list[_Site], bool, bool]:
    """The module-level statements that bind a name ``func`` reads and hold ``old`` -- a global in
    ``func``'s own module, or an attribute of a config module it reads (``_consts.TARGET``) in that
    module -- and whether every such captured value whose value is ``old`` (or a code set named
    ``old``) is bound by a statement this plan can rewrite.

    A default argument is written in ``func``'s own signature, so it is located by the function's
    site, never here. A closure's binding lives in an enclosing function, and an imported name's in
    another module, so neither is ever located: such a referrer is unresolved.

    For a non-table rename only a binding of a name the referrer reads in a referent role is
    rewritten, and only in its bound value: a bare global (``role_names``) in ``func``'s own module,
    a module attribute (``role_attrs``) in another, as :func:`_scan_referrer` found them; a name
    the referrer iterates (``iter_names``, ``iter_attrs``) gives its bound value's elements.
    ``SKIP = "h"`` read only in a comparison is left, and counted (BACKLOG #5980). A container a
    role reads that holds ``old`` (``ALL = [DEST, "OB_A"]``) must be located the same way, and the
    third value says whether there is one."""
    names_by_file: dict[str, set[str]] = {}
    required: set[tuple[str | None, str]] = set()
    role_held = False
    for captured in captured_values(func, func.__module__):
        if captured.source == "default":
            continue
        own_file = func.__code__.co_filename
        file = own_file if captured.source == "global" else captured.module_file
        if file is not None and captured.source != "closure":
            names_by_file.setdefault(file, set()).add(captured.name)
        value = captured.value
        # A container is required only when a role reads it: a label table beside a role
        # (``LABELS = {"diets": ...}``) is not the referent.
        attribute = captured.source == "attribute"
        by_value = captured.name in (role_attrs if attribute else role_names)
        by_element = captured.name in (iter_attrs if attribute else iter_names)
        # A role reads the name the way it reads the container: an iterated dict for its keys,
        # a subscripted one for its values.
        role_holds = (by_value and _holds(value, old)) or (
            by_element and _holds(value, old, elements=True)
        )
        contained = not isinstance(value, str) and role_holds
        role_held = role_held or role_holds
        if (
            (isinstance(value, str) and value == old)
            or contained
            or (isinstance(value, CodeSet) and value.name == old and table_kind == "code_set")
        ):
            required.add((file if captured.source != "closure" else None, captured.name))
    sites: list[_Site] = []
    bound: set[tuple[str | None, str]] = set()
    for file in sorted(names_by_file):
        for stmt, stmt_names in _module_bindings(sources, file, names_by_file[file]):
            span = _Span(stmt.lineno, stmt.end_lineno or stmt.lineno)
            rewritable: frozenset[tuple[int, int]] | None = None
            if table_kind is None:
                allowed: set[tuple[int, int]] | None = None
                found = any(span.start <= p[0] <= span.end for p in sources.occurrences(file, old))
                # The bound value is the referent, not a dict key or a comparison beside it.
                flow = _Flow()
                own = file == func.__code__.co_filename
                read = role_names if own else role_attrs
                iterated = iter_names if own else iter_attrs
                if stmt.value is not None and stmt_names & read:
                    _carried(stmt.value, {}, set(), flow)
                if stmt.value is not None and stmt_names & iterated:
                    _carried_elements(stmt.value, {}, set(), flow)
                rewritable = frozenset(
                    sources.position(file, c) for c in flow.consts if c.value == old
                )
            else:
                allowed = _accessor_positions(sources, file, span, old, table_kind)
                value = stmt.value
                if isinstance(value, ast.Constant) and value.value == old:
                    allowed.add(sources.position(file, value))
                found = bool(allowed)
            if not found:
                # A statement holding old only where this plan will not rewrite it does not locate
                # the binding: A, B = "diets", "x" stays a capture of the old name.
                continue
            bound |= {(file, name) for name in stmt_names}
            sites.append(
                _Site(file, span, frozenset(allowed) if allowed is not None else None, rewritable)
            )
    return sites, required <= bound, role_held


def _holds(value: object, old: str, depth: int = 0, *, elements: bool = False) -> bool:
    """Whether ``value`` is ``old`` or a container holding it, a few levels down: a list, tuple or
    set's elements, a dict's values, or with ``elements`` (a container read by iterating it) a
    dict's keys and not its values. A container global the referrer reads, built from another
    name (``ALL = [DEST, "OB_A"]``), holds the old name with no literal at its own binding, so its
    binding must be located like a string's or the referrer is unresolved (BACKLOG #5980)."""
    if isinstance(value, str):
        return value == old
    if depth >= 4:
        return False
    if isinstance(value, dict):
        return any(
            _holds(v, old, depth + 1) for v in (value.keys() if elements else value.values())
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_holds(v, old, depth + 1) for v in value)
    return False


def _holds_either(value: object, old: str, depth: int = 0) -> bool:
    """Whether ``value`` holds ``old`` read any way, a few levels down: as a value, an element, or
    a dict key at any level (``ROUTES = {"adt": {"OB_X": 1}}``)."""
    if isinstance(value, str):
        return value == old
    if depth >= 4:
        return False
    if isinstance(value, dict):
        return any(_holds_either(v, old, depth + 1) for v in (*value.keys(), *value.values()))
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_holds_either(v, old, depth + 1) for v in value)
    return False


def _binding_read_only_by_referents(
    sources: SourceCache,
    modules: tuple[str, ...] | None,
    file: str,
    pos: _Pos,
    declaring: frozenset[_Pos],
    covering: list[_Site],
) -> bool:
    """Whether every read of the names bound by the module-scope statement holding the literal at
    ``pos`` is one the rename means to change; ``True`` when no such statement holds it.

    Rewriting ``NAME = "old"`` changes every read of ``NAME``, so a read is allowed only if it is
    the definition's own declaring argument (``declaring``, at most one), or it sits in the body of
    a function scanned at one of ``covering``, the sites of the referrers that rewrite this literal
    as a referent. Any other read -- a second declaration (``inbound(NAME, router=NAME)``), another
    object's decorator (``@handler(NAME)``), module-level code, a function no referrer covers, a
    config module that imports it -- would change with it, so the literal is not rewritten: the
    definition then counts as not located, and a referrer as unresolved (BACKLOG #5980). A literal
    a helper returns is read by every call of the helper, so it is held to the same rule, and so
    is a read in a covered body that no role takes (:attr:`_Site.reads`)."""
    names: set[str] = set()
    for stmt, stmt_names in _module_bindings(sources, file, None):
        if stmt.value is not None and any(
            isinstance(node, ast.Constant) and sources.position(file, node) == pos
            for node in ast.walk(stmt.value)
        ):
            names |= stmt_names
    # A helper's returned literal is read by every call of the helper, the same way.
    names |= {
        site.helper
        for site in covering
        if site.helper is not None and site.file == file and pos in site.returned
    }
    if not names:
        return True
    if len(declaring) > 1 or modules is None:
        return False
    for reader_file, node in _name_readers(sources, modules, file, names):
        if reader_file == file and sources.position(file, node) in declaring:
            continue
        if not _in_covered_body(sources, reader_file, node, covering):
            return False
        # In a covered body, only a read a role takes, or one that does not depend on the value:
        # ``if msg.x == TARGET`` beside ``Send(TARGET, msg)`` would change with it (BACKLOG #5980).
        if not any(site.file == reader_file and _key(node) in site.reads for site in covering):
            return False
    return True


def _config_modules(config_dir: Path) -> tuple[str, ...] | None:
    """Every ``.py`` under ``config_dir`` (subdirectories too, since a helper package is importable
    from a config module), as resolved paths. A dot-named directory or file is skipped, and so is a
    virtual environment (a directory holding ``pyvenv.cfg``), whose installed code is no config
    module. ``None`` when the directory cannot be walked, so no reader can be ruled out."""
    root = config_dir.resolve()
    found: list[str] = []
    failed: list[OSError] = []
    for folder, dirs, names in os.walk(root, onerror=failed.append):
        dirs[:] = sorted(
            d
            for d in dirs
            if not d.startswith(".") and not (Path(folder, d, "pyvenv.cfg")).exists()
        )
        found.extend(
            str(Path(folder, n))
            for n in sorted(names)
            # The loader's rule (config_py_files): the suffix in the case the platform matches,
            # so Feed.PY, which the loader runs on Windows, is a reader there.
            if os.path.normcase(n).endswith(".py") and not n.startswith(".")
        )
    if failed:
        _log.debug("rename could not list %s for readers: %s", config_dir, type(failed[0]).__name__)
        return None
    return tuple(found)


def _name_readers(
    sources: SourceCache, modules: tuple[str, ...], file: str, names: set[str]
) -> list[tuple[str, ast.expr]]:
    """Every read of one of ``names``, bound at module scope in ``file``: in ``file`` itself, and in
    any other of ``modules`` that imports any config module, by any spelling, since a name can
    reach it through a re-export as well as from ``file``'s own module. A module that cannot be
    parsed cannot have been run, so it is skipped."""
    out: list[tuple[str, ast.expr]] = []
    parsed = sources.parse(file)
    if parsed is not None:
        out.extend(
            (file, node)
            for node in ast.walk(parsed[0])
            if isinstance(node, ast.Name) and node.id in names and isinstance(node.ctx, ast.Load)
        )
    stems = {Path(module).stem for module in modules}
    for other in modules:
        other_parsed = sources.parse(other) if other != file else None
        if other_parsed is None:
            continue
        tree = other_parsed[0]
        imports = any(
            stems.intersection(
                ((node.module or "").split(".") if isinstance(node, ast.ImportFrom) else [])
                + [part for a in node.names for part in a.name.split(".")]
            )
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
        )
        if imports:
            # ``from _consts import DIET as D`` reads DIET as D.
            spelled = _factory_spellings(tree, names)
            out.extend(
                (other, node)
                for node in ast.walk(tree)
                if (isinstance(node, ast.Name) and node.id in spelled)
                or (isinstance(node, ast.Attribute) and node.attr in names)
            )
    return out


def _in_covered_body(
    sources: SourceCache, file: str, node: ast.expr, covering: list[_Site]
) -> bool:
    """Whether ``node`` sits in the body of a function in ``file`` that lies wholly in one of
    ``covering``'s spans. A decorator, a default or a signature is not the body: it is evaluated
    where the function is defined, so it is not one of the referrer's reads."""
    parsed = sources.parse(file)
    if parsed is None:
        return False
    at = (node.lineno, node.col_offset)
    for scope in ast.walk(parsed[0]):
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            body: ast.stmt | ast.expr = scope.body[0]
        elif isinstance(scope, ast.Lambda):
            body = scope.body
        else:
            continue
        end = (scope.end_lineno or scope.lineno, scope.end_col_offset or 0)
        if not (body.lineno, body.col_offset) <= at <= end:
            continue
        if any(
            site.file == file and site.span.start <= scope.lineno and end[0] <= site.span.end
            for site in covering
        ):
            return True
    return False


def _module_bindings(
    sources: SourceCache, file: str, names: set[str] | None
) -> list[tuple[ast.Assign | ast.AnnAssign | ast.AugAssign, set[str]]]:
    """``file``'s module-scope assignments that bind one of ``names`` (any name, for ``None``),
    with the names each binds. Module scope includes the bodies of top-level
    ``if``/``try``/``with``/``for``/``while`` statements, but never a ``def`` or ``class`` body."""
    parsed = sources.parse(file)
    if parsed is None:
        return []
    out: list[tuple[ast.Assign | ast.AnnAssign | ast.AugAssign, set[str]]] = []
    stack: list[ast.stmt] = list(parsed[0].body)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
            stack.extend(stmt.body)
            stack.extend(getattr(stmt, "orelse", []))
            continue
        if isinstance(stmt, (ast.Try, ast.TryStar)):
            stack.extend(stmt.body + stmt.orelse + stmt.finalbody)
            for handler in stmt.handlers:
                stack.extend(handler.body)
            continue
        if isinstance(stmt, ast.Assign):
            targets: list[ast.expr] = list(stmt.targets)
        elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)):
            targets = [stmt.target]
        else:
            continue
        stmt_names = {n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)}
        if names is not None:
            stmt_names &= names
        if stmt_names:
            out.append((stmt, stmt_names))
    return out


def _fn_span(fn: object) -> tuple[str | None, _Span | None]:
    """The source file + closed line span of a registered Router/Handler (decorators included), or
    ``(None, None)`` when its source can't be located (a callable with no on-disk source)."""
    import inspect

    if not callable(fn):
        return None, None
    target = inspect.unwrap(fn)
    code = getattr(target, "__code__", None)
    if code is None:
        return None, None
    try:
        fn_lines, start = inspect.getsourcelines(target)
    except (OSError, TypeError, SyntaxError, tokenize.TokenError):
        # A file that changed since it loaded (an editor mid-save) cannot be located either.
        return None, None
    file = str(code.co_filename)
    return file, _Span(start, start + len(fn_lines) - 1)


def _statement_span(file: str, start_line: int) -> _Span | None:
    """The closed line span of the logical statement that begins at ``start_line`` in ``file``.

    A code-first ``inbound(...)`` / ``outbound(...)`` call may wrap across physical lines; ``tokenize``
    marks the logical end with a ``NEWLINE`` (bracketed continuations emit ``NL``), so the span runs to
    the first ``NEWLINE`` at or after ``start_line``. Best-effort: an unreadable/odd file yields the
    single start line."""
    try:
        text = Path(file).read_text(encoding="utf-8")
    except OSError:
        return _Span(start_line, start_line)
    end = start_line
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.NEWLINE and tok.start[0] >= start_line:
                end = tok.start[0]
                break
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return _Span(start_line, start_line)
    return _Span(start_line, max(end, start_line))


def _scan_declaration_span(
    config_dir: Path, factories: frozenset[str], old: str, sources: SourceCache
) -> tuple[str | None, _Span | None, dict[_Pos, frozenset[_Pos]]]:
    """Locate the code-first declaration of ``old`` (``Reference("old", …)`` / ``DatabaseLookup("old",
    …)`` / ``FhirLookup("old", …)``) and return its ``(source_file, statement span, name positions)``,
    as :func:`_definition_positions` maps them.

    lookup/fhir_lookup/reference specs carry no source line (unlike inbound/outbound), so the declaring
    statement is found by parsing each config-dir ``.py`` module (``utf-8-sig``, as the loader reads
    it) and matching a call to one of ``factories``, or an alias the module imports one under, whose
    name argument (first positional or ``name=``) is the literal ``old`` or a module constant holding
    it. Returns ``(None, None, {})`` unless exactly one call matches, so a definition this scan cannot
    see, or sees twice (a second branch, a dead copy), counts as not located and the rename is
    refused rather than leaving the declaration under its old name. An unparseable module is skipped.
    Raises :class:`WiringError` when ``config_dir`` cannot be listed, which is not "nothing matches"."""
    # The loader's own file rule: a dot-named backup of a module (vault BACKLOG #2781) or a file in a
    # subdirectory is never run, so a declaration in one must not take the definition edit.
    try:
        modules = config_py_files(config_dir)
    except OSError as exc:
        # Read as an empty directory, this left the definition out of the plan unremarked, and an
        # apply renamed only the referents (vault BACKLOG #5117).
        raise WiringError(f"could not list the config dir {config_dir}: {safe_exc(exc)}") from exc
    found: list[tuple[str, ast.Call, dict[_Pos, frozenset[_Pos]]]] = []
    for path in modules:
        file = str(path)
        # SourceCache reads utf-8-sig and skips a module past the parser's walls (BACKLOG #1858).
        parsed = sources.parse(file)
        if parsed is None:
            continue
        tree = parsed[0]
        spelled = _factory_spellings(tree, factories)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                positions = _definition_positions(sources, file, [node], spelled, old)
                if positions:
                    found.append((file, node, positions))
    if len(found) != 1:
        return None, None, {}
    file, call, positions = found[0]
    return file, _statement_span(file, call.lineno), positions


def _call_name(func: ast.expr) -> str | None:
    """The simple name a call target resolves to — ``Reference`` for both ``Reference(...)`` and
    ``mod.Reference(...)`` — or ``None`` for anything else (a subscription, a lambda, …)."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _unresolved_referrers(
    referrers: list[tuple[Reference, list[_Site], bool]],
    edited: set[tuple[str, int, int]],
    old: str,
    sources: SourceCache,
    shared_kind: str | None,
) -> tuple[Reference, ...]:
    """The referrers that would still read ``old`` after the edits — a real referent the tokenizer
    safely refused to touch (a folded adjacent-string concat / no-interpolation f-string), or a name
    the planner cannot see at any of the referrer's sites (a dynamic name, an imported constant, a
    closure). Reported so a ``--apply`` that renames the definition doesn't silently leave a
    dangling referent.

    Coverage is per occurrence, not per span: every referent position at every site must carry an
    edit (BACKLOG #5620), so one rewritten literal no longer vouches for a second one beside it.
    ``edited`` holds each edit's position as :func:`_source_position` gives it."""
    out: list[Reference] = []
    for ref, sites, complete in referrers:
        occurrences: set[tuple[str, int, int]] = set()
        for site in sites:
            occurrences |= site.occurrences(sources.occurrences(site.file, old), shared_kind)
        if not complete or not occurrences or not occurrences <= edited:
            out.append(ref)
    return tuple(out)


# --- python literal rewriting (tokenize) -------------------------------------


def _source_position(edit: LiteralEdit, bom_files: frozenset[str]) -> tuple[int, int]:
    """``edit``'s position as the AST positions count it. An edit is tokenized from a plain UTF-8
    read, which keeps a byte-order mark as the first character of line 1, while ``SourceCache``
    reads ``utf-8-sig`` and drops it, so on line 1 of a BOM file the two differ by one column."""
    if edit.start_line == 1 and edit.file in bom_files:
        return 1, edit.start_col - 1
    return edit.start_line, edit.start_col


def _py_literal_edits(
    sources: SourceCache, file: str, old: str, new: str, spans: list[_Span]
) -> list[LiteralEdit]:
    """Every plain-``str`` literal whose decoded value == ``old`` inside one of ``spans`` in ``file``.

    tokenize is the authority: an f-string (its own token kinds), a bytes literal, or a fragment of an
    implicit adjacent-string concatenation is never matched — only a lone plain ``str`` whose value is
    exactly ``old``."""
    try:
        # Through the cache, so the plan's snapshot holds the bytes these edits were computed from.
        text = sources.text(file)
    except UnicodeDecodeError as exc:
        _log.debug("rename could not decode %s: %s", file, type(exc).__name__)
        return []
    if text is None:
        return []
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return []

    edits: list[LiteralEdit] = []
    for i, tok in enumerate(toks):
        if tok.type != tokenize.STRING:
            continue
        if not _in_any_span(tok.start[0], spans):
            continue
        if _is_adjacent_concat(toks, i):
            continue
        parsed = _parse_plain_str(tok.string)
        if parsed is None or parsed != old:
            continue
        prefix, quote = _split_open(tok.string)
        if prefix is None or quote is None:
            continue
        new_literal = f"{prefix}{quote}{new}{quote}"
        edits.append(
            LiteralEdit(
                file=file,
                start_line=tok.start[0],
                start_col=tok.start[1],
                end_line=tok.end[0],
                end_col=tok.end[1],
                old_literal=tok.string,
                new_literal=new_literal,
            )
        )
    return edits


def _parse_plain_str(source: str) -> str | None:
    """Decode a STRING token's source to its ``str`` value, or ``None`` if it is a bytes/f-string (or
    otherwise not a plain ``str``). f-strings don't reach here as a single STRING token on 3.12+, but a
    bytes prefix does — reject it so ``b"old"`` never matches a name."""
    prefix, _quote = _split_open(source)
    if prefix is None:
        return None
    low = prefix.lower()
    if "b" in low or "f" in low:
        return None
    try:
        value = ast.literal_eval(source)
    except (ValueError, SyntaxError):
        return None
    return value if isinstance(value, str) else None


def _split_open(source: str) -> tuple[str | None, str | None]:
    """Split a string-literal token into its ``(prefix, opening-quote)`` (e.g. ``("r", '"')``)."""
    m = _STRING_OPEN.match(source)
    if m is None:
        return None, None
    return m.group("prefix"), m.group("quote")


def _is_adjacent_concat(toks: list[tokenize.TokenInfo], i: int) -> bool:
    """Whether the STRING token at ``i`` is part of an implicit adjacent-string concatenation.

    ``"a" "b"`` tokenizes as two back-to-back STRING tokens (trivia — NL/COMMENT — may sit between when
    the pair is bracketed); ``"a" f"{x}"`` puts an ``FSTRING_START`` next to the STRING. Rewriting one
    fragment would corrupt the combined value, so such a token is never matched even if its own fragment
    happens to equal ``old``."""
    return _neighbor_is_string(toks, i, -1) or _neighbor_is_string(toks, i, +1)


def _neighbor_is_string(toks: list[tokenize.TokenInfo], i: int, step: int) -> bool:
    j = i + step
    while 0 <= j < len(toks):
        if toks[j].type in _TRIVIA:
            j += step
            continue
        # STRING *or* an f-string boundary (FSTRING_START ahead / FSTRING_END behind): an implicit concat
        # with an f-string is just as unsafe to split as a plain string-string concat.
        return toks[j].type in _STRING_LIKE
    return False


def _in_any_span(line: int, spans: list[_Span]) -> bool:
    return any(span.start <= line <= span.end for span in spans)


# --- connections.toml text rewriting -----------------------------------------


#: A ``connections.toml`` value a rename rewrites: the file, the connection table (``inbound`` /
#: ``outbound``) and the key path inside an entry (``("name",)``, ``("settings", "reply_from")``).
_TomlTarget = tuple[str, str, tuple[str, ...]]

#: A table header line: ``[[inbound]]``, ``[outbound.settings]``. A quoted key part is not matched,
#: so the lines under it are attributed to no table and are never rewritten. The path is one flat
#: character class, split and checked by :func:`_toml_key_path`: a ``part(.part)*`` group would be
#: a nested quantifier, which the ReDoS gate refuses (tests/test_security_static.py).
_TOML_HEADER = re.compile(r"^\s*\[\[?(?P<path>[A-Za-z0-9_.\s-]+)\]\]?\s*(?:#.*)?$")

#: A bare or dotted key assigned a one-line string with no escape: ``router = "r"``. The key, its
#: leading space included, is checked by :func:`_toml_key_path` as the header's path is.
_TOML_STRING_KEY = re.compile(
    r"^(?P<pre>(?P<key>[A-Za-z0-9_.\s-]+)=\s*)"
    r"(?P<lit>(?P<q>[\"'])(?P<value>[^\"'\\\r\n]*)(?P=q))\s*(?:#.*)?$"
)


def _toml_edits(
    sources: SourceCache, toml_path: str, table: str, keys: tuple[str, ...], old: str, new: str
) -> list[LiteralEdit] | None:
    """Rewrite, as text (no TOML round-trip), every ``<table>`` entry's value at ``keys`` equal to
    ``old`` in ``toml_path``: ``[]`` when no entry holds it, ``None`` when the edits cannot be proved.

    A candidate is a string assignment of ``old`` whose key path, under the table header above it,
    is exactly ``(table, *keys)``, so a ``name`` under ``[inbound.metadata]``, or an outbound named
    like the inbound being renamed, is not one. The candidates are then applied in memory and the
    file parsed again: the result must equal the original with exactly those values changed. A value
    spelled another way (an inline table, a quoted key, an escape) fails that check, so its referrer
    is reported rather than left reading the old name (BACKLOG #5980). The quote style and every
    other byte survive."""
    try:
        # Decoded as apply_rename decodes it, so line numbers agree, from the cached bytes the
        # plan's snapshot holds.
        raw = sources.raw(toml_path)
        if raw is None:
            return None
        text = raw.decode("utf-8")
        before = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        _log.debug("rename could not read %s: %s", toml_path, type(exc).__name__)
        return None
    # ``before`` becomes the expected result: the original with exactly those values changed.
    expected = before
    entries = expected.get(table)
    held = 0
    for entry in entries if isinstance(entries, list) else ():
        parent: object = entry
        for key in keys[:-1]:
            parent = parent.get(key) if isinstance(parent, dict) else None
        if isinstance(parent, dict) and parent.get(keys[-1]) == old:
            parent[keys[-1]] = new
            held += 1
    if not held:
        return []
    wanted = (table, *keys)
    header: tuple[str, ...] | None = ()
    edits: list[LiteralEdit] = []
    lines = source_lines(text)
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        header_match = _TOML_HEADER.match(line)
        if header_match is not None:
            # A path with an empty or spaced part is no header this reads: no table is known.
            header = _toml_key_path(header_match.group("path"))
            continue
        if line.lstrip().startswith("[") and line.rstrip().endswith("]"):
            # A header this pattern does not read (a quoted key part): no table is known until the
            # next one. A line that only starts with "[", a nested array's element, is a value.
            header = None
            continue
        m = _TOML_STRING_KEY.match(line)
        if m is None or m.group("value") != old or header is None:
            continue
        key_path = _toml_key_path(m.group("key"))
        if key_path is None or (*header, *key_path) != wanted:
            continue
        lit, quote, col = m.group("lit"), m.group("q"), len(m.group("pre"))
        edits.append(
            LiteralEdit(
                file=toml_path,
                start_line=lineno,
                start_col=col,
                end_line=lineno,
                end_col=col + len(lit),
                old_literal=lit,
                new_literal=f"{quote}{new}{quote}",
            )
        )
    for edit in edits:
        _apply_one(lines, edit)
    try:
        after = tomllib.loads("".join(lines))
    except tomllib.TOMLDecodeError as exc:
        _log.info("rename refused its edits to %s: they do not parse (%s)", toml_path, exc)
        return None
    # By repr, so a nan, which never equals itself, still compares equal to the nan it was.
    return edits if repr(after) == repr(expected) else None


#: The characters of a bare TOML key part.
_TOML_BARE_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


def _toml_key_path(key: str) -> tuple[str, ...] | None:
    """A bare dotted TOML key's parts (``settings . reply_from`` -> ``("settings", "reply_from")``),
    or ``None`` when a part is empty or holds a character a bare key cannot (a space inside it)."""
    parts = tuple(part.strip() for part in key.split("."))
    if all(part and _TOML_BARE_KEY_CHARS.issuperset(part) for part in parts):
        return parts
    return None


# --- apply -------------------------------------------------------------------


def _region(lines: list[str], edit: LiteralEdit) -> tuple[str, int]:
    """The text of ``edit``'s lines joined, and the offset in it where the edit's span ends."""
    region_lines = lines[edit.start_line - 1 : edit.end_line]
    region = "".join(region_lines)
    return region, len(region) - (len(region_lines[-1]) - edit.end_col)


def _apply_one(lines: list[str], edit: LiteralEdit) -> None:
    """Replace ``edit``'s span, which carries its old literal, in place."""
    region, end = _region(lines, edit)
    new_region = region[: edit.start_col] + edit.new_literal + region[end:]
    # Re-split as apply_rename split the file, so an earlier edit on its first line still indexes it.
    lines[edit.start_line - 1 : edit.end_line] = source_lines(new_region)


def _span_text(lines: list[str], edit: LiteralEdit) -> str | None:
    """The text ``edit`` spans in ``lines``, or ``None`` past the end, with its line ends as
    ``\\n``: the plan read the literal with universal newlines, so a literal continued over a CRLF
    line end still matches it."""
    if edit.end_line > len(lines):
        return None
    region, end = _region(lines, edit)
    return region[edit.start_col : end].replace("\r\n", "\n").replace("\r", "\n")


def _already_renamed(lines: list[str], edits: list[LiteralEdit]) -> bool:
    """Whether every edit's new literal sits where applying the edits would have put it.

    A new literal is one line (a name holds no line break), so an edit moves the text after it on
    its last line by the literal's change in length, and every later line up by the lines it spanned."""
    line_shift = 0
    prev: tuple[int, int, int, int] | None = None  # the last edit's old end, and where it now ends
    for edit in sorted(edits, key=lambda e: (e.start_line, e.start_col)):
        if prev is not None and edit.start_line == prev[0]:
            at = (prev[2], prev[3] + edit.start_col - prev[1])
        else:
            at = (edit.start_line + line_shift, edit.start_col)
        line, col = at
        if (
            line > len(lines)
            or lines[line - 1][col : col + len(edit.new_literal)] != edit.new_literal
        ):
            return False
        line_shift += edit.start_line - edit.end_line
        prev = (edit.end_line, edit.end_col, at[0], at[1] + len(edit.new_literal))
    return True


# --- name safety + registry helpers ------------------------------------------


def _validate_new_name(config_dir: Path, target_kind: str, new: str) -> None:
    """Reject a ``new`` name that is unsafe to embed in a source literal, and — for a file-backed kind —
    that would escape the ``codesets/`` directory (reusing codeset_edit's traversal/drive checks)."""
    if not isinstance(new, str) or not new:
        raise WiringError("the new name must be a non-empty string")
    # A name is embedded verbatim into a Python/TOML string literal; a quote, backslash, or control
    # char would break out of the literal (or the value). Names are simple identifiers-in-practice —
    # refuse anything that could corrupt the rewrite.
    if has_control_char(new):
        raise WiringError(f"the new name {new!r} must not contain control characters")
    if has_lone_surrogate(new):
        # Not encodable as UTF-8, so no file could be written with it.
        raise WiringError(f"the new name {new!r} must not contain a lone surrogate")
    if any(ch in new for ch in ("'", '"', "\\")):
        raise WiringError(f"the new name {new!r} must not contain a quote or backslash")
    # A renamed connection must still load (BACKLOG #1107): refuse here, before any file is rewritten.
    # A FhirLookup name passes the same rule at registration (Registry.add_fhir_lookup).
    if target_kind in ("inbound", "outbound", "fhir_lookup") and not is_connection_name(new):
        raise WiringError(
            f"the new name {new!r} is not a valid connection name: it must match "
            f"{CONNECTION_NAME_PATTERN}"
        )
    # A renamed reference set must still load: Registry.add_reference refuses a set name ending in a
    # space (BACKLOG #6613). U+0000 is a control character, refused above.
    if target_kind == "reference" and new.endswith(" "):
        raise WiringError(
            f"the new name {new!r} is not a valid set name: it must not end with a space"
        )
    if target_kind in _FILE_BACKED_KINDS:
        # Reuse the exact traversal/drive/containment rules the codeset writer enforces on a file stem.
        from messagefoundry.config.code_sets import CODESETS_DIR_NAME
        from messagefoundry.config.codeset_edit import _validate_name

        _validate_name(config_dir / CODESETS_DIR_NAME, new)


def _is_registered(registry: Registry, target_kind: str, name: str) -> bool:
    return name in _table(registry, target_kind)


def _table(registry: Registry, target_kind: str) -> Mapping[str, object]:
    tables: dict[str, Mapping[str, object]] = {
        "inbound": registry.inbound,
        "outbound": registry.outbound,
        "router": registry.routers,
        "handler": registry.handlers,
        "code_set": registry.code_sets,
        "reference": registry.references,
        "lookup": registry.lookups,
        "fhir_lookup": registry.fhir_lookups,
    }
    return tables[target_kind]


def _is_connections_toml(source_file: str) -> bool:
    return Path(source_file).name == CONNECTIONS_FILE_NAME


def _under_config_dir(config_dir: Path, file: str) -> str | None:
    """Return ``file`` if it resolves at or under ``config_dir`` (so we never rewrite a module imported
    from site-packages), else ``None``. Best-effort; an unresolvable path is dropped."""
    try:
        resolved = Path(file).resolve()
        if resolved.is_relative_to(config_dir.resolve()):
            return str(resolved)
    except (OSError, ValueError):
        return None
    return None
