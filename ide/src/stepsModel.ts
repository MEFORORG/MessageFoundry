// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
// Pure (vscode-free) view-model behind the read-only Steps view (ADR 0076 §2 phase 2b / #222).
//
// It consumes the `messagefoundry-toolkit lens parse --json` contract (ADR 0076 §3) — the toolkit owns
// the grammar, this file NEVER parses Python — and folds it, together with the module source text, into an
// ordered, nested row view-model that the webview renders (a Corepoint-style typed Steps VIEW).
// Separated from stepsView.ts so the mapping is unit-testable node-side with the committed fixtures
// (no Extension Host): kind→row-type, params display, the in-place `code`-row passthrough (the §4
// degradation ladder — an unrecognized line is never hidden), the coverage/order invariant (every row
// rendered, in order), the parse-error→fallback decision, and the redacted-by-default live-value merge.
// No vscode, no I/O.
//
// Live-value acquisition (ADR 0076 addendum, 2026-07-10): the trace event/invocation shapes below are
// imported as TYPES ONLY from liveDebugModel (erased at compile time; that module is vscode-free too,
// so this one stays node-testable). The values come from a SECOND `dryrun --trace json` the provider
// shells (ADR 0072), never from reaching into LiveDebugController's private trace state.
import type { TraceInvocation, TraceValue } from "./liveDebugModel";

// ---- the `lens parse --json` contract (ADR 0076 §3; mirror of messagefoundry_toolkit/lens.py output) --------

export type RowKind =
  | "action"
  | "lookup"
  | "control"
  | "send"
  | "code"
  | "diagnostic"
  // ADR 0076 Amendment A (#248): a run of standalone comment lines. Emitted only at contract 2 -- an
  // engine asked for contract 1 never sends one, which is how an older IDE can never meet it (A.7).
  | "note"
  // ADR 0076 Amendment D (#232): a `@router`'s routing return. Carries HANDLER names, a different
  // namespace from a send row's outbound-connection names at a different pipeline stage (D.5).
  | "route";

/** One row of a handler's Steps, exactly as `lens parse` emits it (§3). Fields are per-kind. */
export interface LensRow {
  kind: RowKind;
  line_start: number; // 1-based, inclusive
  line_end: number; // 1-based, inclusive
  nesting: number; // 0 = top of the def body; +1 per control block
  // A stable id for the row's SUITE — the enclosing block's header line as a string (the def body uses the
  // def line). Rows that share it are true siblings; the webview offers a drag-reorder drop only among them
  // and greys an ↑/↓ at a suite edge (a reorder never crosses into/out of an if/for body — that would
  // change when the code runs). Absent on an older contract → the webview offers no cross-row drops (safe).
  suite?: string;
  // action rows
  action?: string;
  // lookup | diagnostic rows (diagnostic = log_note / checkpoint, ADR 0106 §5 K)
  call?: string;
  // lookup rows, and the `read_field` action row (ADR 0089 row 4): the name the call's result binds to.
  // Read-only: the engine offers no rename, because renaming the target alone would orphan its later uses.
  assign_to?: string;
  // action | lookup | diagnostic rows
  params?: Record<string, unknown>;
  // The subset of `params` whose argument is a Python literal (`ast.Constant`) — the only params the
  // lens can edit in place from a scalar (§5). Emitted by `lens parse` on action/lookup rows; the
  // webview offers ONLY these as editable inputs (an expression/list slot always refuses a scalar edit,
  // F6). Absent on an older contract / a hand-built test row → treated as "all params editable".
  literal_params?: string[];
  // ADR 0076 Amendment E (#237) -- per-argument input modes, emitted on action / lookup / diagnostic rows
  // at contract 2 by an engine that carries them. `param_modes` is TOTAL over `params` (AC-M1) and says
  // what SHAPE each argument is; `literal_params` above still says what is EDITABLE as a literal, and the
  // two are different questions (E.10). `param_parts` maps each templated argument to the parts the
  // engine read back out of its f-string, or null when it has no parts form. `template_params` lists the
  // arguments the engine will accept a `{"parts": [...]}` write into. All three are ABSENT on contract 1
  // and on an engine that predates them -- read through {@link paramModeViews}, never directly.
  param_modes?: Record<string, string>;
  param_parts?: Record<string, unknown>;
  template_params?: string[];
  // control rows
  control?: "if" | "elif" | "else" | "for" | "raise";
  test_src?: string | null;
  recognized?: boolean;
  // A recognized native control idiom's descriptive header + captured display operand (ADR 0089 Phase C):
  // e.g. `label: "for each PID segment"`, `operand: "PID"`. Absent on a plain/unrecognized control (and on
  // an older contract) → the row falls back to its generic `CONTROL_LABELS` title. Read-only (recognition
  // + display only — Phase C never edits the if/for structure).
  label?: string | null;
  operand?: unknown;
  // send rows
  outbounds?: string[];
  // A `return []` explicit filter (the store maps it to FILTERED) — an additive flag on a send row so it
  // renders as "Filter" without overloading empty `outbounds` (a dynamic-destination Send also has none).
  filtered?: boolean;
  // ADR 0104 fan-out: a mid-body `sends.append(Send(...))` accumulator send (vs. a terminal
  // `return Send(...)`). It is NOT a return, so insert-after is allowed and it is a normal reorderable
  // step. Absent on every returned send + older contract (→ treated as a return, unchanged).
  appended?: boolean;
  // note rows (Amendment A A.1) -- the comment body without its leading `#`, the physical line(s)
  // verbatim, and whether it is a read-only pragma (fmt off / lint suppression / region). A run of
  // lines joins with a newline; editing `text` re-renders each line from its OWN indent and `#` prefix.
  text?: string;
  raw?: string;
  pragma?: boolean;
  // route rows (Amendment D D.3) -- the selected handler names, and an additive `unrouted` flag for a
  // routed-NOWHERE return (`return []` / `()` / `None` / bare `return`), which maps to the store
  // disposition UNROUTED (logged, never dropped). A DYNAMIC return also has empty `handlers` but carries
  // NO `unrouted`, so the two are distinguishable -- never key "routes nowhere" on emptiness.
  handlers?: string[];
  unrouted?: boolean;
  // ADR 0104 fan-out: the accumulator's managed scaffold — `"collector_init"` on `sends = []`,
  // `"return_collector"` on the bare `return sends` footer. A `code` row carrying this stays read-only
  // (the kind is unchanged); the webview renders it muted, and the footer counts as a return (insert-after
  // suppressed). Absent on every ordinary code row + older contract.
  scaffold?: "collector_init" | "return_collector";
}

/**
 * Whether a row is a terminal RETURN — a returned send (`return Send(...)` / `return [Send, ...]` /
 * `return []`) or the accumulator's `return sends` footer (`scaffold === "return_collector"`). A mid-body
 * `sends.append(Send(...))` (`appended === true`) is NOT a return. Insert-AFTER is suppressed on a return
 * (a step after it is dead code); this keys that suppression on return-statement-ness, NOT on the `send`
 * kind — so an append (a real middle-of-body step) allows insert-after. Orthogonal to read-only-ness,
 * which keys on `scaffold`/`kind`. A row with neither flag (every estate return) reads as a return, so
 * behaviour is unchanged. A Router's `route` row is its return statement (the lens emits one only for a
 * `return`), so it is a return too (BACKLOG #5838). Accepts a minimal shape so DOM-derived contexts
 * (RowDropContext) can call it.
 */
export function isReturnRow(row: {
  kind: RowKind;
  appended?: boolean;
  scaffold?: string;
}): boolean {
  return (
    (row.kind === "send" && row.appended !== true) ||
    row.kind === "route" ||
    row.scaffold === "return_collector"
  );
}

/** One `@handler`'s contract: its registered name, def line, and ordered rows. */
export interface LensHandler {
  handler: string;
  module: string;
  def_line: number;
  rows: LensRow[];
  // ADR 0104 §2.3 P2: the handler's recognized message type, for the field-picker scope. Optional — a
  // typeless handler / older contract omits them (→ generic, unscoped picker).
  accepts_types?: string[];
  inferred_type?: { code?: string; trigger?: string };
  // ADR 0076 Amendment D -- which element this projection is. Absent on a contract-1 payload (which only
  // ever carries handlers), so `role ?? "handler"` is the correct read everywhere.
  role?: "handler" | "router";
  // The contract version the engine actually emitted, echoed back so the view can tell a v2 engine from
  // a v1 one without re-deriving it from the row kinds present.
  contract_version?: number;
}

/** The whole-file `lens parse --json` payload: `{ module, handlers }` (see __main__._lens). */
export interface LensParseResult {
  module: string;
  handlers: LensHandler[];
}

// ---- contract negotiation (ADR 0076 §A.7 / §D.7) ----------------------------------------------------
//
// `lens parse` emits no schema version of its own and the extension shells whatever `messagefoundry` is
// on PATH, so BOTH skew directions are handled explicitly rather than discovered at render time:
//
//  * an OLDER extension meeting a NEWER engine passes no `--contract`, so the engine defaults to the
//    shipped contract and never sends a kind that extension has no title for (it would render a blank,
//    titleless row); and
//  * a NEWER extension meeting an OLDER engine passes `--contract`, which that engine's argument parser
//    rejects — so the CLI wrapper retries WITHOUT the flag and degrades to the v1 projection (no note
//    rows, no router Steps) instead of surfacing an argument error.
//
// Both the constant and the predicate live here, in the vscode-free model module, so the negotiation is
// unit-testable without the Extension Host.

/** The row-contract version this extension can RENDER — the `note` + `route` kinds (Amendments A + D). */
export const LENS_CONTRACT = 2;

const UNKNOWN_ARG_RE = /unrecognized arguments?|no such option|unknown option|invalid choice/i;

/**
 * Whether CLI output is an argument parser rejecting a flag it does not know (argparse's wording, plus
 * the common alternatives). Deliberately NARROW: a genuine refusal — a syntax error in the module, an
 * unknown contract version, a stale row coordinate — must NOT match, or a real error would be silently
 * retried away and reported as a downgrade.
 */
export function looksLikeUnknownArgument(text: string): boolean {
  return UNKNOWN_ARG_RE.test(text);
}

/**
 * {@link looksLikeUnknownArgument} over a thrown value (the `runJson*` failure path). A cliJson
 * `CliOutputError` no longer quotes the CLI's output, so its verdict travels as `argumentRejected`,
 * decided where the output was read. Checked by shape, because cliJson imports this module.
 */
export function isUnknownArgumentError(err: unknown): boolean {
  const rejected = err instanceof Error ? (err as { argumentRejected?: unknown }).argumentRejected : undefined;
  if (typeof rejected === "boolean") {
    return rejected;
  }
  return looksLikeUnknownArgument(err instanceof Error ? err.message : String(err));
}

// ---- the row view-model the webview renders ---------------------------------------------------------

/** One read-only parameter of a row's form (label + display value). */
export interface ParamField {
  name: string;
  value: string;
}

/**
 * One rendered row. `index` is its 0-based position within the handler — the coverage invariant means
 * `index` also equals the row's position in `LensHandler.rows`, so a test can assert the view-model
 * partitions the def body in order. `liveValue` is attached (redacted by default) by {@link mergeLiveValues}.
 */
export interface RowViewModel {
  index: number;
  kind: RowKind;
  nesting: number;
  lineStart: number;
  lineEnd: number;
  // The control keyword for a `control` row (`if`/`elif`/`else`/`for`/`raise`), carried through so the DOM can
  // tell an `elif`/`else` CONTINUATION of a block apart from a genuine following sibling at the same nesting —
  // needed to find a dropped-after block's VISUAL bottom (the insertion-bar anchor, {@link insertionBarAnchor}).
  // Undefined for non-control rows.
  control?: "if" | "elif" | "else" | "for" | "raise";
  // The row's suite id (see {@link LensRow.suite}) + whether it can be REORDERED (drag/↑/↓). `movable` is
  // computed once at fold time (it needs the contract's `control` field, absent from this view-model) so
  // the webview stays a pure consumer. Optional only so a hand-built test row may omit it (→ not movable);
  // {@link buildRowViewModel} always populates it.
  suite?: string;
  movable?: boolean;
  // ADR 0104 fan-out — carried through so the DOM can stamp `data-appended`/`data-scaffold` (for the
  // muted scaffold styling + the position mirror) and `data-is-return`. `isReturn` is precomputed
  // ({@link isReturnRow}) so both the model and the CSP-isolated webview mirror agree on it.
  appended?: boolean;
  scaffold?: "collector_init" | "return_collector";
  isReturn?: boolean;
  // A `return []` filter send — carried so the per-row "+ dest" button is hidden on it (fanning out a
  // "drop the message" step is not meaningful; use Add→Send). Absent on every other row.
  filtered?: boolean;
  // A read-only PRAGMA note — carried so the webview greys its edit/delete controls rather than letting
  // the user discover the engine's refusal as an error toast (F6). Absent on every other row.
  pragma?: boolean;
  // Whether the per-row Delete button is drawn: {@link isRowDeletable}, minus a control block, which
  // waits on an engine check (BACKLOG #5944; buildRowViewModel says why). Absent means false.
  deletable?: boolean;
  title: string;
  subtitle?: string;
  badge?: string; // e.g. "unrecognized" for a control whose test is outside the bounded grammar (§4)
  params: ParamField[];
  // The recognized vocabulary name — an `action` row's action (e.g. "set_field") OR a `lookup` row's call
  // (e.g. "code_lookup") — enabling the HL7 field picker on a path slot (ADR 0104 §2.3). Undefined for
  // code/control rows / hand-built test rows.
  action?: string;
  /**
   * Names of the params that are editable in phase 3 (ADR 0076 §5) — a subset of `params[].name`.
   * Only recognized `action`/`lookup`/`send` rows have any; `code`/`control` rows are read-only, so this
   * is always empty for them (they are never regenerable from a template). A `send` row's synthetic `to`
   * field is editable only when it has exactly one static destination (a list-of-Sends / dynamic
   * destination is out of v1 edit scope — the engine refuses it). The webview renders a param whose name
   * is in this list as an enabled input; every other field stays disabled + read-only. Optional so a
   * hand-built RowViewModel (tests) may omit it — treated as "nothing editable".
   */
  editableParams?: string[];
  /**
   * Per-argument input modes (ADR 0076 Amendment E, BACKLOG #237), keyed by param name. Present ONLY when
   * the engine sent `param_modes` for this row; ABSENT means the engine is older or was asked for contract
   * 1, and the row renders exactly as it did before modes existed ({@link editableParams} alone). Absence
   * never means "every argument is dynamic" (E.8). It widens nothing on its own: {@link editableParams}
   * is unchanged, so a renderer that ignores this field behaves as it always has.
   */
  paramModes?: Record<string, ParamModeView>;
  code?: string; // verbatim source slice — code rows only (the degradation-ladder passthrough)
  liveValue?: string; // redacted-by-default #92 annotation (see mergeLiveValues); undefined = none
  /**
   * Which kind of annotation `liveValue` holds. `mergeLiveValues` folds the inline values' TEXT into one
   * string and used to drop their `kind`, so a skipped-lookup row rendered inside the live-value tooltip
   * and told the author it was showing a redacted live value -- the opposite of what happened (BACKLOG
   * #1761). Carried so the renderer can offer the right affordance instead.
   */
  liveValueKind?: "value" | "warning";
  /**
   * The PROJECTION-TIME source text of this row's [lineStart, lineEnd] range — the row exactly as the user
   * saw it when the lens projected the inputs (engine newline model: split on `\r\n`|`\r`|`\n`, joined by
   * `\n`, no trailing EOL; mirrors `messagefoundry_toolkit/lens._physical_lines`). Carried through an edit as the
   * engine's `expect_src` so `lens rewrite` refuses a stale coordinate before splicing the wrong same-shape
   * row (F7). It is NEVER re-derived from the live buffer at edit time — that is what made the guard
   * tautological (the engine would compare the buffer against itself). Optional so a hand-built
   * RowViewModel (tests) may omit it.
   */
  expectSrc?: string;
}

/** One handler's rendered Steps. */
export interface HandlerViewModel {
  handler: string;
  defLine: number;
  // The element's role (ADR 0076 Amendment D). Every row of this element is stamped with it so the
  // Add-palette can grey the items that role may not author, instead of letting the user pick one and
  // meet the engine's refusal as an error toast (F6). Optional only so a hand-built test view-model may
  // omit it; buildHandlerViewModel always populates it, defaulting to "handler".
  role?: "handler" | "router";
  rows: RowViewModel[];
}

// ---- friendly labels (Corepoint action analogs, ADR 0076 §2 table) ---------------------------------

const ACTION_LABELS: Record<string, string> = {
  copy_field: "Copy Field",
  set_field: "Set Field",
  append_to_field: "Append to Field",
  format_date: "Format Date",
  convert_case: "Convert Case",
  split_field: "Split Field",
  copy_segment: "Copy Segment",
  delete_segment: "Delete Segment",
  read_field: "Read Field",
};

const LOOKUP_LABELS: Record<string, string> = {
  db_lookup: "DB Lookup",
  fhir_lookup: "FHIR Lookup",
  code_lookup: "Code Lookup",
};

// Diagnostics (ADR 0106 §5 K / Group 4) — the one output-independent side effect (DEBUG-only logging).
const DIAGNOSTIC_LABELS: Record<string, string> = {
  log_note: "Log Note",
  checkpoint: "Checkpoint",
};

const CONTROL_LABELS: Record<string, string> = {
  if: "If",
  elif: "Else If",
  else: "Else",
  for: "For each",
  raise: "Raise",
};

/** Title-case a snake_case identifier for a fallback label (e.g. `new_helper` → "New Helper"). */
export function humanizeIdentifier(name: string): string {
  return name
    .split("_")
    .filter((w) => w.length > 0)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join(" ");
}

// ---- param rendering ---------------------------------------------------------------------------------

/**
 * Render one contract param value for display. `lens parse` emits a literal arg as its JSON value
 * (string / number / bool / null, or a list of those) and anything else as verbatim source text (a
 * bounded `Message` read like `msg["PID-5.1"]`). Strings pass through verbatim (so a source snippet
 * reads naturally); scalars/arrays are stringified.
 */
export function renderParamValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (typeof value === "string") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((v) => renderParamValue(v)).join(", ");
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  return String(value);
}

/** The ordered read-only form fields for a row's params (insertion order = call arg order). */
export function paramsToFields(params: Record<string, unknown> | undefined): ParamField[] {
  if (!params) {
    return [];
  }
  return Object.entries(params).map(([name, value]) => ({ name, value: renderParamValue(value) }));
}

// ---- row → view-model --------------------------------------------------------------------------------

/** Split module source into lines the way the parser did (`str.splitlines()` semantics for \n / \r\n). */
export function splitLines(source: string): string[] {
  return source.split(/\r?\n/);
}

/**
 * Split module source into physical lines on `\r\n` / `\r` / `\n` ONLY — the exact newline set the engine
 * uses (`messagefoundry_toolkit/lens._physical_lines`, matching the CPython tokenizer / AST line numbers). Used for
 * every source→line-range slice in the build path so a projection-time `expectSrc` compares byte-for-byte
 * against what `lens rewrite` recomputes from the buffer (F7). NOT `str.splitlines()`'s wider Unicode set
 * (vertical tab, form feed, NEL, U+2028/9), which would insert phantom breaks and spuriously refuse.
 */
export function physicalLines(source: string): string[] {
  return source.split(/\r\n|\r|\n/);
}

/** The verbatim source of a row's inclusive 1-based [lineStart, lineEnd] range (for `code` rows). */
function sliceSource(lines: string[], lineStart: number, lineEnd: number): string {
  // Clamp defensively: a dirty buffer edited in a split view can be shorter than the parsed file.
  const from = Math.max(1, lineStart);
  const to = Math.min(lines.length, lineEnd);
  if (to < from) {
    return "";
  }
  return lines.slice(from - 1, to).join("\n");
}

/** The human title for a row (kind-specific). Exported so the kind coverage is directly testable. */
export function rowTitle(row: LensRow): string {
  switch (row.kind) {
    case "action":
      return row.action ? (ACTION_LABELS[row.action] ?? humanizeIdentifier(row.action)) : "Action";
    case "lookup":
      return row.call ? (LOOKUP_LABELS[row.call] ?? humanizeIdentifier(row.call)) : "Lookup";
    case "control":
      // A recognized Phase-C idiom carries a descriptive label (ADR 0089); else the generic control label.
      if (row.label) {
        return row.label;
      }
      return row.control ? (CONTROL_LABELS[row.control] ?? humanizeIdentifier(row.control)) : "Control";
    case "send":
      // An explicit `return []` filter reads as "Filter"; a real Send stays "Send".
      return row.filtered ? "Filter" : "Send";
    case "diagnostic":
      return row.call ? (DIAGNOSTIC_LABELS[row.call] ?? humanizeIdentifier(row.call)) : "Diagnostic";
    case "note":
      // Titled honestly as what it is. NOT "Note": no heuristic decides whether a comment is prose or
      // commented-out code (A.5), so the row says "Comment" and shows the text verbatim.
      return row.pragma ? "Pragma" : "Comment";
    case "route":
      // A routed-nowhere return reads as "Unrouted" (the store disposition), never "Filter" -- a router
      // does not filter, and conflating the two would misdescribe what the engine records.
      return row.unrouted ? "Unrouted" : "Route";
    case "code":
      // ADR 0104 fan-out scaffold — the managed accumulator boundary reads as a muted, non-actionable
      // step (still a read-only code row underneath).
      if (row.scaffold === "collector_init") return "Fan-out";
      if (row.scaffold === "return_collector") return "Deliver";
      return "Code";
  }
}

/** The secondary line for a row (the control test, the lookup or read-field assignment target, the send targets). */
function rowSubtitle(row: LensRow): string | undefined {
  if (row.kind === "control") {
    return row.test_src ?? undefined;
  }
  if (row.assign_to) {
    return `→ ${row.assign_to}`;
  }
  if (row.kind === "send") {
    if (row.filtered) {
      return "(drop the message)";
    }
    const outs = row.outbounds ?? [];
    return outs.length > 0 ? outs.join(", ") : "(dynamic destination)";
  }
  if (row.kind === "route") {
    // The Handlers the router selects (BACKLOG #5941). A routed-nowhere return already reads
    // "Unrouted" in its title; a dynamic one projects no names and has none to show.
    const names = row.handlers ?? [];
    if (row.unrouted) {
      return undefined;
    }
    return names.length > 0 ? `→ ${names.join(", ")}` : "(dynamic selection)";
  }
  if (row.kind === "diagnostic") {
    // The template (log_note) / label (checkpoint) literal — the one meaningful, editable field.
    const p = row.params ?? {};
    const text = p.template ?? p.label;
    return text !== undefined ? renderParamValue(text) : undefined;
  }
  if (row.scaffold === "collector_init") {
    return "collect the fan-out sends";
  }
  if (row.scaffold === "return_collector") {
    return "deliver the collected sends";
  }
  return undefined;
}

/** The read-only param fields for a row (send rows surface their destinations as a `to` field, route
 *  rows their Handlers as a `handlers` field, comma-separated). */
function rowParams(row: LensRow): ParamField[] {
  if (row.kind === "send") {
    const outs = row.outbounds ?? [];
    return [{ name: "to", value: outs.length > 0 ? outs.join(", ") : "(dynamic destination)" }];
  }
  if (row.kind === "route") {
    // BACKLOG #5941. A routed-nowhere return gets no field: the projection cannot tell a bare
    // `return`, which the engine refuses to write a list into, from `return []`. A dynamic selection
    // gets a read-only placeholder, never sent back as a name: editableParamNames omits it.
    const names = row.handlers ?? [];
    if (row.unrouted === true) {
      return [];
    }
    return [{ name: "handlers", value: names.length > 0 ? names.join(", ") : "(dynamic selection)" }];
  }
  if (row.kind === "note") {
    // BACKLOG #5841. A Comment shows and edits its text in a field: one line in a text input, a
    // multi-line run in a textarea that keeps its line count (renderLiteralInputHtml). A pragma gets
    // none, since the engine refuses to edit one (ADR 0076 A.4); its raw line shows in the row body
    // instead (renderRowHtml).
    const text = row.text;
    return text !== undefined && row.pragma !== true ? [{ name: "text", value: text }] : [];
  }
  return paramsToFields(row.params);
}

/**
 * Whether a row kind is a recognized, lens-editable row (ADR 0076 §5 + ADR 0106 §5 K). `diagnostic`
 * (log_note/checkpoint) is editable too — only its template/label LITERAL, enforced by the engine's
 * `_editable_slots` (operands render verbatim / read-only).
 */
export function isRowEditable(kind: RowKind): boolean {
  return (
    kind === "action" ||
    kind === "lookup" ||
    kind === "send" ||
    kind === "diagnostic" ||
    kind === "note" ||
    kind === "route"
  );
}

/**
 * Whether a row is editable IN PRACTICE — {@link isRowEditable} on its kind, minus a PRAGMA note. A
 * pragma (a formatter or lint suppression, a region marker) is functional code: the engine refuses
 * set_params, delete_row and move_row on it (ADR 0076 A.4), so offering the controls would guarantee an
 * error toast (F6). Everything that gates a control on editability keys on this, not on the kind alone.
 */
export function isRowMutable(row: { kind: RowKind; pragma?: boolean }): boolean {
  return isRowEditable(row.kind) && row.pragma !== true;
}

/**
 * Whether a row is a Read Field (`name = msg.field(path)`, ADR 0089 row 4). It binds a name later steps
 * use, so deleting it, or moving it below a use or into a block, would leave that use unbound. The engine
 * refuses delete_row and move_row on it (BACKLOG #1505), so the webview offers neither: no trash, no
 * arrows, no drag, no cut. Its `path` stays editable.
 */
export function isBindingRead(row: { kind: RowKind; action?: string }): boolean {
  return row.kind === "action" && row.action === "read_field";
}

/**
 * Whether a row can be REORDERED within its suite (drag-and-drop or ↑/↓): a recognized action/lookup/send
 * row, OR a whole `if`/`for` control BLOCK (its header row moves the block — header + body — as one unit,
 * ADR 0089). An `elif`/`else` header is part of its `if`, not independently movable; a `code` row is the
 * degradation catch-all (a comment / multi-statement group has no single statement to relocate). The engine
 * is authoritative (it locates the statement by header line, re-indents across nesting for a cross-suite
 * drop, and refuses an empty-source / into-self / stale drop); this gates which rows the webview makes
 * draggable + shows ↑/↓ on.
 */
export function isRowMovable(row: LensRow): boolean {
  // A `note` is NOT movable in v1: a comment is not a statement, so the engine has nothing to relocate,
  // and ADR 0076 A.6 records that move/delete of a recognized row ALREADY re-attaches neighbouring
  // comments to the wrong step — a movable note would render that misattribution as a confident caption.
  if (row.kind === "note" || isBindingRead(row)) {
    return false;
  }
  return (
    isRowMutable(row) ||
    (row.kind === "control" && (row.control === "if" || row.control === "for" || row.control === "raise"))
  );
}

/**
 * Whether a row can be DELETED. Mirrors the toolkit's delete gate (messagefoundry_toolkit/lens rewrite_source):
 * any lens-editable leaf (action/lookup/send/diagnostic), plus a whole `if`/`for` control BLOCK (its
 * header removes the block). A `raise`/`elif`/`else`/`code` row is NOT deletable — the engine refuses it
 * (so the webview greys the trash to avoid an error toast, F6).
 */
export function isRowDeletable(row: LensRow): boolean {
  if (isBindingRead(row)) {
    return false;
  }
  return isRowMutable(row) || (row.kind === "control" && (row.control === "if" || row.control === "for"));
}

/** Whether a row kind carries typed call arguments: `params`, `literal_params` and (Amendment E) modes. */
function hasTypedParams(kind: RowKind): boolean {
  return kind === "action" || kind === "lookup" || kind === "diagnostic";
}

/**
 * The param names editable in phase 3 for a row (a subset of its rendered fields). `action`/`lookup`
 * rows expose only their **literal-valued** params (`literal_params` from the contract): an
 * expression/list-valued slot — `db_lookup(..., params={...})`, `split_field(..., dests=[...])` — always
 * refuses a scalar edit, so offering it as editable would guarantee an error toast (F6). A `send` row
 * exposes `to` only when it has exactly one static destination (list-of-Sends / dynamic destinations are
 * out of v1 edit scope). `code`/`control` rows expose none — they stay read-only (the §4 degradation
 * ladder). A contract that omits `literal_params` (older engine / hand-built row) degrades to the prior
 * "all params editable".
 */
export function editableParamNames(row: LensRow): string[] {
  // action / lookup / diagnostic expose only their literal-valued params (diagnostics: the template/label
  // literal — operands are excluded by the engine, so `literal_params` already omits them, ADR 0106 §5 K).
  if (hasTypedParams(row.kind)) {
    const names = Object.keys(row.params ?? {});
    if (row.literal_params === undefined) {
      return names;
    }
    const literal = new Set(row.literal_params);
    return names.filter((name) => literal.has(name));
  }
  if (row.kind === "send") {
    return (row.outbounds ?? []).length === 1 ? ["to"] : [];
  }
  // A note exposes its comment text; a pragma exposes nothing (the engine refuses the edit).
  if (row.kind === "note") {
    return row.pragma === true ? [] : ["text"];
  }
  // A route exposes its handler list — but only when the selection is STATIC. A dynamic return projects
  // `handlers: []` with no `unrouted`, and editing that would flatten real code to a literal list.
  // The field shows the names comma-joined and the page posts them split on commas and trimmed, so a
  // name holding a comma or edge whitespace would come back changed; such a list stays read-only.
  if (row.kind === "route") {
    const names = row.handlers ?? [];
    if (names.some((h) => h.includes(",") || h.trim() !== h || h === "")) {
      return [];
    }
    return names.length > 0 || row.unrouted === true ? ["handlers"] : [];
  }
  return [];
}

// ---- per-argument input modes (ADR 0076 Amendment E, BACKLOG #237) ---------------------------------
//
// The engine decides every mode and every permission; this section only reads what it sent. It never
// looks at an argument's Python source to classify it, because a TypeScript reading of Python would be
// the second grammar E.5 refuses. Every writable mode below comes from an engine-issued list
// (`literal_params` via editableParamNames, and `template_params`), so the IDE offers only writes the
// engine has said it will accept.

const PARAM_MODES = ["static", "templated", "dynamic"] as const;

/** An argument's shape: a literal, a bounded interpolation over message reads, or anything else. */
export type ParamMode = (typeof PARAM_MODES)[number];

function isParamMode(value: unknown): value is ParamMode {
  return (PARAM_MODES as readonly unknown[]).includes(value);
}

/** Whether `value` is a plain JSON object (not null, not an array). */
function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** One part of a templated argument: literal text, or one HL7 path read. Exactly one key, always. */
export type TemplatePart = { text: string } | { path: string };

/** The `set_params` value that writes a template: `{"parts": [...]}` (the engine renders the f-string). */
export interface TemplateValue {
  parts: TemplatePart[];
}

/** What the model knows about one argument's mode, for the mode selector (step 3 of #237). */
export interface ParamModeView {
  mode: ParamMode;
  /**
   * The engine's parts for a `templated` argument: the list, or `null` when the interpolation has no parts
   * form (for example a `msg.field("X", 2)` read). `undefined` when the argument is not templated, or the
   * engine sent no `param_parts`. With no parts, show the argument's source (its `params` value) instead.
   */
  parts?: TemplatePart[] | null;
  /**
   * The modes an edit may WRITE into this argument, in the order `static`, `templated`. Empty means
   * read-only. `dynamic` is never here: a dynamic argument is read-only (E.6.4, AC-M5), and nothing may
   * write a dynamic value.
   */
  writable: readonly ParamMode[];
}

/** Whether `value` is exactly one wire part: an object with one key, `text` or `path`, holding a string. */
function isTemplatePart(value: unknown): value is TemplatePart {
  if (!isRecord(value)) {
    return false;
  }
  const keys = Object.keys(value);
  return (
    keys.length === 1 &&
    (keys[0] === "text" || keys[0] === "path") &&
    typeof value[keys[0]] === "string"
  );
}

function isTemplatePartList(value: unknown): value is TemplatePart[] {
  return Array.isArray(value) && value.every(isTemplatePart);
}

/**
 * Read a wire parts list, or `null` when it is not a list of well-formed parts. Only the JSON shape is
 * checked. Whether the parts make a valid template (a non-empty path, at least one path) stays the
 * engine's call, and a bad one comes back as a refusal.
 */
export function readTemplateParts(value: unknown): TemplatePart[] | null {
  // A copy, so an editor that changes the returned list never changes the projected row it came from.
  return isTemplatePartList(value) ? value.map(copyTemplatePart) : null;
}

/** A fresh copy of a well-formed part. */
function copyTemplatePart(part: TemplatePart): TemplatePart {
  return "text" in part ? { text: part.text } : { path: part.path };
}

/**
 * Whether `value` is a `{"parts": [...]}` template value, and nothing else. The guard for a webview
 * message that posts a template (step 3 of #237), next to the `string | number` check an edit has today.
 */
export function isTemplateValue(value: unknown): value is TemplateValue {
  return isRecord(value) && Object.keys(value).length === 1 && isTemplatePartList(value.parts);
}

/**
 * The `set_params` value that writes `parts` as a template: `{parts}`, the list copied but each part left
 * as given. It never repairs a part: a malformed one must reach the engine, which refuses it.
 */
export function templateValue(parts: readonly TemplatePart[]): TemplateValue {
  return { parts: [...parts] };
}

/**
 * The per-argument modes of one row, keyed by param name, or `undefined` when the row has none to give.
 *
 * `undefined` for any row that is not an action, lookup or diagnostic, and for one whose engine sent no
 * `param_modes` map: contract 1, or an engine older than Amendment E. The caller then keeps today's
 * literal-or-read-only split ({@link editableParamNames}). An absent map is never read as "every argument
 * is dynamic" (E.8).
 *
 * Inside a map, the rules are:
 *
 * - An argument's mode is the engine's. A name with no mode, or a mode string this IDE does not know (a
 *   newer engine), is left out, so {@link paramWritableModes} falls back to the old split for it alone.
 * - `dynamic` is read-only, always.
 * - `static` is writable on an argument in `literal_params` (as before modes existed), and also on one in
 *   `template_params`, because the engine accepts a literal wherever it accepts a template. That is how
 *   a templated argument switches back to a literal. An absent `literal_params` beside a present
 *   `param_modes` grants nothing: the old "absent means all editable" reading is for engines without
 *   modes, and applying it here would offer a display keyword a write the engine refuses.
 * - `templated` is writable only on an argument in `template_params`. An absent `template_params` (an
 *   engine that sends modes but predates template writes) offers no template write at all.
 * - A templated argument outside `template_params` (a lookup's statement, a diagnostic's template, a
 *   locator) is read-only here. Measured on the engine piece at 5d7a274ca, the engine does accept a
 *   literal into those, but it issues no list saying so, and this model offers only writes an engine
 *   list names.
 */
export function paramModeViews(row: LensRow): Record<string, ParamModeView> | undefined {
  const modes: unknown = row.param_modes;
  if (!hasTypedParams(row.kind) || !isRecord(modes)) {
    return undefined;
  }
  const editable = new Set(Array.isArray(row.literal_params) ? row.literal_params : []);
  const templateOk = new Set(Array.isArray(row.template_params) ? row.template_params : []);
  const partsMap: unknown = row.param_parts;
  const views: Record<string, ParamModeView> = {};
  for (const name of Object.keys(row.params ?? {})) {
    const mode = Object.hasOwn(modes, name) ? modes[name] : undefined;
    if (!isParamMode(mode)) {
      continue;
    }
    const writable: ParamMode[] = [];
    if (mode !== "dynamic") {
      if (editable.has(name) || templateOk.has(name)) {
        writable.push("static");
      }
      if (templateOk.has(name)) {
        writable.push("templated");
      }
    }
    const view: ParamModeView = { mode, writable };
    if (mode === "templated" && isRecord(partsMap) && Object.hasOwn(partsMap, name)) {
      view.parts = readTemplateParts(partsMap[name]);
    }
    // defineProperty, not assignment: a kwarg named `__proto__` must become an own key, not a prototype.
    Object.defineProperty(views, name, { value: view, enumerable: true, writable: true, configurable: true });
  }
  return views;
}

/** The mode view of one argument, read as an OWN key so `toString` or `constructor` never resolves. */
function ownModeView(vm: RowViewModel, name: string): ParamModeView | undefined {
  const views = vm.paramModes;
  return views !== undefined && Object.hasOwn(views, name) ? views[name] : undefined;
}

/**
 * The mode of one argument of a rendered row, or `undefined` when the engine sent none for it. Show no
 * mode selector for `undefined`: the row predates modes, and its argument is not known to be dynamic.
 */
export function paramModeOf(vm: RowViewModel, name: string): ParamMode | undefined {
  return ownModeView(vm, name)?.mode;
}

/**
 * The modes an edit may write into one argument of a rendered row: the one call the mode selector needs,
 * whichever engine it meets. With modes it is the engine-derived {@link ParamModeView.writable}. Without
 * them it is today's split: `["static"]` for an argument in {@link RowViewModel.editableParams}, else
 * `[]`.
 */
export function paramWritableModes(vm: RowViewModel, name: string): readonly ParamMode[] {
  const view = ownModeView(vm, name);
  if (view !== undefined) {
    return view.writable;
  }
  return (vm.editableParams ?? []).includes(name) ? ["static"] : [];
}

/** Which of the engine's `set_params` refusals a `lens rewrite` error is, for an inline message. */
export type RewriteRefusalKind = "dynamic" | "literal-only" | "template-shape" | "column-limit";

// The engine's machine-readable refusal codes (messagefoundry_toolkit/lens.py, the `REFUSAL_*` constants), each
// mapped to its kind. `lens rewrite` emits one beside every refusal as `{"error": ..., "code": ...}`, and
// the lens docstring calls changing a code's string a contract change. Every other code, the generic
// `refused` included, is not a mode refusal.
const REFUSAL_CODES: Readonly<Record<string, RewriteRefusalKind>> = {
  "dynamic-mode": "dynamic",
  "template-shape": "template-shape",
  "literal-only": "literal-only",
  "column-limit": "column-limit",
};

// The FALLBACK for an engine that predates the codes: substrings of its refusal text
// (messagefoundry_toolkit/lens.py, `_render_moded_value`, `_refuse_templated_write`, `_check_parts_spec`,
// `_render_parts`, `_refuse_overlong_template_lines`). Template-shape is checked FIRST because it is the
// only mode family whose messages quote user text (a refused path, verbatim), so a path spelling another
// family's needle must not be filed under it. The other mode families quote only a Python parameter
// name, which cannot contain a space and so cannot spell any needle here.
const REWRITE_REFUSALS: ReadonlyArray<[RewriteRefusalKind, readonly string[]]> = [
  [
    "template-shape",
    [
      "write a template as {'parts'",
      "an object value must be {'parts'",
      // Narrower than "must be a list": a route row's refusal "'handlers' must be a list" is not this.
      "'parts' must be a list",
      "exactly one key",
      "must be {'text'",
      "cannot be encoded as UTF-8",
      "must be non-empty",
      "at least one 'path'",
      "did not render to a bounded interpolation",
    ],
  ],
  ["dynamic", ["is in dynamic mode", "would write a dynamic-mode argument"]],
  ["literal-only", ["takes a literal only"]],
  // Narrower than "column limit": a note row's over-long comment names the column limit too.
  ["column-limit", ["column limit - shorten the template"]],
];

/**
 * Classify a `set_params` refusal from `lens rewrite` as one of the mode refusals, or `undefined` for any
 * other error.
 *
 * The engine's `code` ({@link RewriteOutcome.code}) decides first. When it is present it is the whole
 * answer: a known code maps to its kind, and any other code, the generic `refused` included, is not a
 * mode refusal, whatever its text says. Only when the code is ABSENT (an engine that predates the codes)
 * does the text decide, by substring. A rewording in lens.py then turns a match into `undefined`, which
 * degrades to the plain error message rather than to a wrong kind.
 */
export function classifyRewriteRefusal(
  error: string | undefined,
  code?: string,
): RewriteRefusalKind | undefined {
  if (code !== undefined) {
    return Object.hasOwn(REFUSAL_CODES, code) ? REFUSAL_CODES[code] : undefined;
  }
  if (!error) {
    return undefined;
  }
  // Every mode refusal but the column limit opens with "parameter '<name>'". Requiring that prefix keeps
  // an unrelated error that quotes user text (a handler name, an unknown param name) from matching.
  const aboutParameter = error.startsWith("parameter '");
  for (const [kind, needles] of REWRITE_REFUSALS) {
    if (kind !== "column-limit" && !aboutParameter) {
      continue;
    }
    if (needles.some((needle) => error.includes(needle))) {
      return kind;
    }
  }
  return undefined;
}

/** Fold one contract row + the module lines into its view-model. */
export function buildRowViewModel(row: LensRow, index: number, lines: string[]): RowViewModel {
  const vm: RowViewModel = {
    index,
    kind: row.kind,
    nesting: row.nesting,
    lineStart: row.line_start,
    lineEnd: row.line_end,
    movable: isRowMovable(row),
    isReturn: isReturnRow(row),
    title: rowTitle(row),
    params: rowParams(row),
    editableParams: editableParamNames(row),
    action: row.action ?? row.call, // ADR 0104 §2.3: recognized name (action OR lookup call, e.g. code_lookup)

    // The row's projected source — sliced from the SAME (engine-newline) lines the projection parsed, so
    // it equals `"\n".join(_physical_lines(src)[start-1:end])` on the engine side (F7). `.slice` clamps an
    // over-range end exactly like Python's slice, so a shorter dirty buffer never throws here.
    expectSrc: lines.slice(row.line_start - 1, row.line_end).join("\n"),
  };
  const subtitle = rowSubtitle(row);
  if (subtitle !== undefined) {
    vm.subtitle = subtitle;
  }
  if (row.suite !== undefined) {
    vm.suite = row.suite;
  }
  if (row.appended === true) {
    vm.appended = true;
  }
  if (row.scaffold !== undefined) {
    vm.scaffold = row.scaffold;
  }
  if (row.filtered === true) {
    vm.filtered = true;
  }
  if (row.kind === "control" && row.control !== undefined) {
    vm.control = row.control;
  }
  // A control block deletes from its header in the engine, but no trash or menu Delete is offered
  // on it until the engine checks for a name the block binds and a later step reads (BACKLOG #5944).
  if (isRowDeletable(row) && row.kind !== "control") {
    vm.deletable = true;
  }
  // A control row whose test falls outside the bounded grammar keeps its structure but is flagged — it
  // is still shown, never hidden (§4 degradation ladder). recognized is only meaningful for controls.
  if (row.kind === "control" && row.recognized === false) {
    vm.badge = "unrecognized";
  }
  if (row.kind === "code") {
    vm.code = sliceSource(lines, row.line_start, row.line_end);
  }
  // A note renders its own verbatim line(s) in the same read-only slot a code row uses, so an IDE that
  // knows the kind shows the comment rather than a blank row.
  if (row.kind === "note") {
    vm.code = row.raw ?? sliceSource(lines, row.line_start, row.line_end);
    vm.pragma = row.pragma === true;
  }
  const modes = paramModeViews(row);
  if (modes !== undefined) {
    vm.paramModes = modes;
  }
  return vm;
}

/** Fold one handler contract + module source into its rendered Steps (rows in contract order). */
export function buildHandlerViewModel(handler: LensHandler, lines: string[]): HandlerViewModel {
  return {
    handler: handler.handler,
    defLine: handler.def_line,
    // A contract-1 payload carries only handlers, so an absent `role` reads as "handler" everywhere.
    role: handler.role ?? "handler",
    rows: handler.rows.map((row, i) => buildRowViewModel(row, i, lines)),
  };
}

/** Fold the whole `lens parse` payload + module source into per-handler view-models. */
export function buildHandlerViewModels(
  parse: LensParseResult,
  source: string,
): HandlerViewModel[] {
  // Engine newline model so a row's projected `expectSrc` (and code-row slice) matches what `lens rewrite`
  // recomputes from the buffer (F7). `source` is the document text AT PROJECTION TIME — the snapshot the
  // user saw — so slicing it here is the row's projected source, never a live-buffer re-read.
  const lines = physicalLines(source);
  return parse.handlers.map((h) => buildHandlerViewModel(h, lines));
}

// ---- the parse-error → text-editor fallback decision (ADR 0076 §4 / §6 gate 6) ----------------------

/** Whether the lens should step aside to the plain text editor, and the notice to show if so. */
export interface FallbackDecision {
  fallback: boolean;
  reason?: string;
}

/**
 * Decide whether to fall back to the text editor. The lens is a projection of *parseable* code, so it
 * refuses in two cases (never a silent blank): the CLI could not parse the file (a whole-file refusal —
 * `error` is the CLI/exec message), or the file parsed but defines no `@handler` (routers are out of v1
 * scope, so there is nothing to project). A successful parse with ≥1 handler renders. Pure/testable.
 */
export function shouldFallBackToText(
  parse: LensParseResult | null,
  error: string | null,
): FallbackDecision {
  if (error) {
    return {
      fallback: true,
      reason: `MessageFoundry: cannot open the Steps view — ${error}. Opening as text.`,
    };
  }
  if (!parse || parse.handlers.length === 0) {
    return {
      fallback: true,
      reason:
        "MessageFoundry: no @handler found in this module — the Steps view shows Handlers only. Opening as text.",
    };
  }
  return { fallback: false };
}

// ---- live-value merge (#92 / ADR 0072) --------------------------------------------------------------

/**
 * A structural subset of liveDebug's `InlineValue` — deliberately re-declared here (not imported) so
 * this module stays vscode-free and node-side-testable. `line` is 0-based (VS Code coordinates, as
 * liveDebug emits); `after` is the rendered annotation, which is ALREADY redacted (the `▸ ⋯`
 * placeholder) whenever the caller obtained it with reveal off — this module never un-redacts anything.
 */
export interface LiveInlineValue {
  line: number; // 0-based
  after: string;
  kind: "value" | "warning";
}

/**
 * The tooltip on a row whose annotation is a SKIPPED LIVE LOOKUP (BACKLOG #1761).
 *
 * A `db_lookup`/`fhir_lookup` does not do I/O in a dry-run -- it RAISES, and the tracer records a
 * `live_lookup_skipped` annotation and re-raises so the disposition is byte-identical
 * (`dryrun_trace.classify_live_lookup`). The row's old tooltip said "Live value (redacted by default)",
 * which is wrong twice over: it is not a value and nothing was redacted.
 *
 * So the tooltip names the mechanism ADR 0010 already specifies instead of restating the failure --
 * `ADR 0010`: "a feed that uses it is previewed by stubbing its wrapper". That is the supported preview
 * path, and pointing at it is the whole of this item: the engine is unchanged and nothing is mocked.
 */
export const LIVE_LOOKUP_TIP =
  "Live read-only lookup: a dry-run cannot run it, so this row was not evaluated. " +
  "Preview the feed by stubbing this call's wrapper function (ADR 0010).";

/** The tooltip on a row showing a real captured value. Unchanged wording (BACKLOG #92). */
export const LIVE_VALUE_TIP = "Live value (redacted by default — synthetic samples only)";

/** The redacted annotation shown by default (matches liveDebug's VALUE_MARKER + REVEAL_PLACEHOLDER). */
export const REDACTED_LIVE_VALUE = "▸ ⋯";

/**
 * Attach live values to the rows they belong to, by line containment. An inline value on 0-based line
 * `iv.line` belongs to a row whose 1-based [lineStart, lineEnd] contains `iv.line + 1`. When several
 * fall in one row, their annotations are joined in line order. This is a THIN, pure read of whatever the
 * caller already computed — crucially it never reveals anything: with reveal off (the default) each
 * `after` is the redacted `▸ ⋯`, so the merged `liveValue` is redacted too. Mutates + returns `rows`.
 */
export function mergeLiveValues(rows: RowViewModel[], inline: LiveInlineValue[]): RowViewModel[] {
  const ordered = [...inline].sort((a, b) => a.line - b.line);
  for (const row of rows) {
    const hits = ordered.filter(
      (iv) => iv.line + 1 >= row.lineStart && iv.line + 1 <= row.lineEnd,
    );
    if (hits.length > 0) {
      row.liveValue = hits.map((h) => h.after).join("  ·  ");
      // A warning WINS over a value. `traceRowValues` already suppresses values on a warned line, so a
      // warning hit means this row's annotation is the skipped-lookup notice, not a reading.
      row.liveValueKind = hits.some((h) => h.kind === "warning") ? "warning" : "value";
    }
  }
  return rows;
}

/**
 * Which kind of trigger armed a pending re-projection, and therefore whether live values may be
 * attached to it at all (BACKLOG #1759).
 *
 * A SAVE-triggered projection may attach them; a CHANGE-triggered one may NOT. This is a SEPARATE and
 * STRICTLY STRONGER condition than {@link shouldAttachLiveValues}, never a replacement for it -- the
 * provider ANDs the two, so live values attach on a strict SUBSET of the cases the dirty-state gate
 * alone would allow. #225's hazard (a disk trace's line numbers describing a pre-edit file) therefore
 * cannot be reintroduced by this: a conjunction can only narrow.
 *
 * A SAVE ARRIVING WHILE A CHANGE IS PENDING WINS. The flag is only ever SET, never cleared, until a
 * render consumes it. That direction is deliberate: a save is the instant `disk == buffer`, which is
 * exactly when live values become attachable, so letting a later keystroke downgrade it would discard
 * a reading the user just earned by saving.
 */
export class LiveValueArming {
  #armed = false;

  /** A save (or a save the guard deferred and still owes) armed the pending projection. */
  armSave(): void {
    this.#armed = true;
  }

  /** A buffer change armed it. Deliberately a NO-OP on the flag: a change never arms live values,
   *  and it must not DISARM a save that is already pending. */
  armRowsOnly(): void {}

  /** Read and reset, for a render that is about to run. Consuming here mirrors the debouncer cancel
   *  and the guard's debt take: this render satisfies whatever was pending. */
  consume(): boolean {
    const armed = this.#armed;
    this.#armed = false;
    return armed;
  }

  /** Whether a save is currently pending, without consuming it. Tests only -- the provider consumes. */
  get pending(): boolean {
    return this.#armed;
  }
}

/**
 * Whether the lens should attach live values on THIS projection, given the open document's dirty state.
 *
 * Live values come from a SECOND `dryrun --trace json` that reads the module **from disk** (the addendum
 * design: a self-contained trace, deliberately NOT the live buffer). The rows, in contrast, are projected
 * from the LIVE buffer (`lens parse -` over stdin) so their coordinates describe what the user sees. When
 * the document is **dirty** — an unsaved structural edit (insert/delete/move) shifted every following row,
 * or any unsaved change made buffer != disk — the disk trace's line numbers describe the PRE-edit file,
 * so mapping them onto the shifted buffer rows by line containment ({@link mergeLiveValues}) would land a
 * marker on the WRONG row (BACKLOG #225). A dry-run cannot reflect an unsaved buffer, so the lens SKIPS
 * live values while dirty (the toolbar's redacted placeholder stands) and re-attaches them on the next
 * SAVE, when disk == buffer realigns the coordinates. Pure — the provider passes `document.isDirty`.
 */
export function shouldAttachLiveValues(isDirty: boolean): boolean {
  return !isDirty;
}

// ---- live-value acquisition: the lens's second traced dry-run (ADR 0076 addendum / ADR 0072) --------
//
// The provider shells `dryrun --trace json` against a chosen SYNTHETIC sample, filters the result to the
// open module (liveDebug.invocationsForFile), then folds the invocations into the redacted-by-default
// inline values these two pure helpers produce; {@link mergeLiveValues} attaches them to rows by line
// containment. The redaction MIRRORS liveDebug's inline path EXACTLY (same `▸ ⋯` placeholder, same
// "REDACTED" CLI sentinel, same live-lookup warning) so PHI can never surface through the lens.

/** The exact sentinel the CLI substitutes for a captured value when `--show-phi` was NOT passed (ADR
 * 0072 §5); a value equal to it always renders as the placeholder, mirroring liveDebug's `TRACE_REDACTED`. */
const TRACE_REDACTED = "REDACTED";
/** liveDebug's VALUE_MARKER / REVEAL_PLACEHOLDER — kept in sync so both surfaces read identically. */
const VALUE_MARKER = "▸";
const REVEAL_PLACEHOLDER = "⋯";
/** liveDebug's WARNING_TEXT — a live db_lookup/fhir_lookup cannot be evaluated in an offline preview. */
const LIVE_LOOKUP_WARNING = "⚠ live lookup — not evaluated in preview";

/** One captured item on a line: a local assignment (`mrn`) or a `msg[...]` write. */
interface TraceLineItem {
  label: string;
  value: TraceValue;
}

/**
 * Render one captured value. Off-reveal it is ALWAYS the placeholder — a defense-in-depth belt beyond the
 * CLI's own redaction, so a real value can never leak through the lens even if a caller mis-wires the gate
 * — and a value the CLI already redacted stays a placeholder even under reveal. Mirrors liveDebug.renderValue.
 */
function renderTraceValue(value: TraceValue, reveal: boolean): string {
  if (!reveal || value === TRACE_REDACTED) {
    return REVEAL_PLACEHOLDER;
  }
  return JSON.stringify(value); // "SMITH" / 12345 / true / null
}

/** The row annotation text: a single `▸ ⋯` placeholder off-reveal; the value(s) on-reveal. */
function renderTraceAfter(items: TraceLineItem[], reveal: boolean): string {
  if (!reveal) {
    return `${VALUE_MARKER} ${REVEAL_PLACEHOLDER}`; // === REDACTED_LIVE_VALUE
  }
  if (items.length === 1) {
    return `${VALUE_MARKER} ${renderTraceValue(items[0].value, true)}`;
  }
  return `${VALUE_MARKER} ${items.map((it) => `${it.label} = ${renderTraceValue(it.value, true)}`).join(", ")}`;
}

/**
 * Fold the open module's Router/Handler invocations (from a second `dryrun --trace json`) into the
 * redacted-by-default {@link LiveInlineValue}s the lens attaches to rows. Locals assigned and `msg[...]`
 * writes are attributed to their producing line; across traced messages the newest invocation touching a
 * line wins. A `live_lookup_skipped` annotation renders a warning on its line and suppresses any value
 * there. `reveal` defaults OFF and the provider ALWAYS calls it off (the lens never un-redacts / never
 * passes `--show-phi`); the parameter exists only so the redaction is unit-testable against real values.
 * Pure — no vscode, no I/O.
 */
export function traceRowValues(invocations: TraceInvocation[], reveal = false): LiveInlineValue[] {
  const byLine = new Map<number, TraceLineItem[]>(); // 1-based line → items
  const warnings = new Map<number, string>(); // 1-based line → call name
  for (const inv of invocations) {
    const local = new Map<number, TraceLineItem[]>();
    for (const ev of inv.events) {
      const items = local.get(ev.line) ?? [];
      for (const [name, value] of Object.entries(ev.assigned ?? {})) {
        items.push({ label: name, value });
      }
      for (const w of ev.writes ?? []) {
        items.push({ label: `msg["${w.path}"]`, value: w.value });
      }
      if (items.length > 0) {
        local.set(ev.line, items);
      }
    }
    for (const [line, items] of local) {
      byLine.set(line, items); // newest invocation (latest message) wins for a shared line
    }
    for (const ann of inv.annotations) {
      if (ann.kind === "live_lookup_skipped") {
        warnings.set(ann.line ?? inv.def_line ?? 1, ann.call);
      }
    }
  }
  const out: LiveInlineValue[] = [];
  for (const [line, items] of byLine) {
    if (warnings.has(line)) {
      continue; // a live-lookup line raised before assigning — the warning speaks for it
    }
    out.push({ line: line - 1, after: renderTraceAfter(items, reveal), kind: "value" });
  }
  for (const line of warnings.keys()) {
    out.push({ line: line - 1, after: LIVE_LOOKUP_WARNING, kind: "warning" });
  }
  return out.sort((a, b) => a.line - b.line);
}

/**
 * Assemble the lens's `dryrun --trace json` argv (the caller adds `--json` via runJson). It NEVER contains
 * `--show-phi`: the lens is redacted-by-default and, unlike the Test Bench, must not request real values —
 * so the CLI redacts every captured value at the source (ADR 0072 §5) and no PHI leaves the Python process.
 * Pure (no vscode) so the "no `--show-phi` in the default argv" guarantee is directly unit-testable.
 */
export function buildLensTraceArgs(configDir: string, samplePath: string): string[] {
  return ["dryrun", "--config", configDir, "--messages", samplePath, "--trace", "json"];
}

// ---- phase 3 editing: edit request + rewrite result + loop guard (ADR 0076 §5) ----------------------

/** A webview → provider param-edit message (one field changed on a recognized row). */
export interface EditMessage {
  command: "edit";
  handler: string;
  lineStart: number;
  lineEnd: number;
  name: string; // the param name (e.g. "dst", "to")
  // The new value, as typed in the field. A `number` for a number-kind widget (BACKLOG #1760) so it
  // round-trips to the engine as a JSON number and renders as an int/float literal — a string would
  // render a re-typed string literal (`_render_literal` emits `6` for an int but `"6"` for a str).
  // A {@link TemplateValue} writes the argument in templated mode (ADR 0076 Amendment E, #237): the
  // engine renders the parts to an f-string and checks it reads back. Offer it only for an argument
  // whose {@link paramWritableModes} include `templated`. `null` is a cleared number field of an
  // `X | None` param, which the engine writes as None (BACKLOG #5942). A string list is a route row's
  // `handlers`, which the engine's set_route takes as a list (BACKLOG #5941).
  value: string | number | null | readonly string[] | TemplateValue;
  // The row's PROJECTION-TIME source text (the row as the user saw it when the lens projected the inputs),
  // echoed back from the webview's `data-expect-src` and carried to `lens rewrite` as `expect_src` (F7).
  // Optional so a hand-built message (tests / an older payload) may omit it — then no stale check is sent.
  expectSrc?: string;
  // The id of the projection the edit was made on, echoed from the page's `<meta name="mf-projection">`.
  // Only the rebaser reads it (BACKLOG #5943); an edit without it is never rebased. Not sent to the engine.
  projection?: number;
  // The row version the page last applied from the host's `rowSource` acknowledgement, echoed from the
  // row's `data-row-ver`; absent while the page shows the row as projected. Only the rebaser reads it,
  // and only a version it sent to that page counts (BACKLOG #5943). Not sent to the engine.
  rowVer?: number;
  // The order the provider received the message in ({@link QueuedEditRebaser.arrive}), set by the
  // provider on receipt and never read from the page: readEditMessage and readEditStamp ignore it. The
  // page posts in order, so a write that arrived later was posted after this message (BACKLOG #5943).
  arrival?: number;
}

/** The `lens rewrite` edit spec (mirror of messagefoundry_toolkit/lens.rewrite_source's contract). */
export interface EditRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "set_params";
  // A number-kind field carries a JS number so `JSON.stringify` emits a bare `6` (an int/float literal),
  // not `"6"` (a re-typed string literal) — BACKLOG #1760. A template is `{"parts": [...]}` (#237).
  // A cleared nullable number field is `null`, rendered None (BACKLOG #5942), and a route's `handlers`
  // a string list (BACKLOG #5941). Every other param stays a string.
  params: Record<string, string | number | null | readonly string[] | TemplateValue>;
  // The projected row's source text from the LIVE buffer (no EOL). `lens rewrite` verifies it still
  // matches the row before splicing, so a stale coordinate (a coincidental same-shape row) is refused
  // instead of edited in the wrong place (F7). Omitted → no stale check (older/no-buffer callers).
  expect_src?: string;
}

/**
 * Map a webview edit message to the engine's `lens rewrite` edit spec (ADR 0076 §5) — pure, so the
 * mapping is unit-testable without the Extension Host. A string value is rendered by the engine as a
 * Python **string literal** when the current argument is a literal (the common analyst edit: a field
 * path, a code, a destination name); a number value (a number-kind widget, BACKLOG #1760) passes through
 * as a JSON number so the engine renders an int/float literal, not a re-typed `"6"`. The engine refuses
 * — and the provider surfaces — an edit of an argument that is currently an expression, so the lens
 * never guesses.
 *
 * `expectSrc` is the row's PROJECTION-TIME source text (the row as the user saw it when the lens
 * projected the inputs). It is taken from the explicit argument when given (older 2-arg callers) and
 * otherwise from `msg.expectSrc`; when present it is carried as `expect_src` so the engine can reject a
 * stale coordinate before splicing (F7). Crucially it is the PROJECTED source, never a live-buffer
 * recompute — recomputing it from the same buffer sent as stdin made the guard tautological.
 */
export function buildEditRequest(msg: EditMessage, expectSrc?: string): EditRequest {
  const req: EditRequest = {
    handler: msg.handler,
    line_start: msg.lineStart,
    line_end: msg.lineEnd,
    op: "set_params",
    // A template passes through as posted. It is not reshaped here: a malformed one must reach the
    // engine intact, so the engine's own shape check refuses it rather than a repaired template landing.
    params: { [msg.name]: msg.value },
  };
  const src = expectSrc ?? msg.expectSrc;
  if (src !== undefined) {
    req.expect_src = src;
  }
  return req;
}

/** The outcome of shelling `lens rewrite`: the rewritten source, or a refusal message. */
export interface RewriteOutcome {
  source?: string;
  error?: string;
  /**
   * The engine's machine-readable refusal code (`{"error": ..., "code": ...}`), when it sent one. Absent
   * from an engine that predates the codes, and from a failure that never reached the CLI's JSON path.
   */
  code?: string;
}

/**
 * Interpret a `lens rewrite` CLI result (pure — testable with a canned CLI output). On exit 0 the
 * stdout is the rewritten module source (byte-identical outside the edited row). On a refusal the CLI
 * prints `{"error": …, "code": …}` + exit 1; anything else falls back to stderr. Never throws.
 */
export function parseRewriteResult(result: { stdout: string; stderr: string; code: number }): RewriteOutcome {
  if (result.code === 0) {
    return { source: result.stdout };
  }
  const text = result.stdout.trim();
  if (text) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (isRecord(parsed) && typeof parsed.error === "string") {
        const outcome: RewriteOutcome = { error: parsed.error };
        if (typeof parsed.code === "string") {
          outcome.code = parsed.code;
        }
        return outcome;
      }
    } catch {
      // stdout was not JSON — fall through to stderr.
    }
  }
  return { error: result.stderr.trim() || "lens rewrite failed" };
}

/**
 * The text to show for a refused param edit: a plain sentence for each mode refusal
 * ({@link classifyRewriteRefusal}), with the engine's own message after it, or the engine's message
 * alone for any other refusal. The engine's message stays in every case, because it names the argument
 * and, for a column limit, the line and its width.
 */
export function rewriteRefusalMessage(outcome: RewriteOutcome): string {
  const detail = outcome.error ?? "lens rewrite failed";
  switch (classifyRewriteRefusal(outcome.error, outcome.code)) {
    case "dynamic":
      return (
        "this argument is in dynamic mode. It is an expression the Steps view cannot write back, " +
        `so it is read-only here. Edit it in the code view. (${detail})`
      );
    case "literal-only":
      return (
        // The engine's message names the arguments that take a template; its list is not copied here.
        `this argument takes a literal only, not a template. (${detail})`
      );
    case "template-shape":
      return `the template was refused, and nothing was written. (${detail})`;
    case "column-limit":
      return (
        "the line would pass the column limit, so nothing was written. The engine writes every field " +
        "read with an empty-text fallback, msg[\"X\"] or \"\", so rewriting an older template makes each " +
        "bare read longer. Shorten the template's text, or edit it in the code view. " +
        `(${detail})`
      );
    default:
      return detail;
  }
}

/** The row and param a webview edit or pick addresses, echoed from the control's data-* attributes. */
interface EditCoords {
  handler: string;
  lineStart: number;
  lineEnd: number;
  name: string;
  // The row's PROJECTION-TIME source, echoed from `data-expect-src` — the F7 stale-coordinate guard
  // input. Never recomputed from the live buffer (that made the guard tautological).
  expectSrc: string;
}

/** The edit coordinates of an untrusted webview message, or `undefined` when any is missing. */
function readEditCoords(m: Record<string, unknown>): EditCoords | undefined {
  const { handler, lineStart, lineEnd, name, expectSrc } = m;
  if (
    typeof handler !== "string" ||
    typeof lineStart !== "number" ||
    typeof lineEnd !== "number" ||
    // A line number is a whole number; NaN, a fraction or an infinity addresses no row (BACKLOG #5942).
    !Number.isSafeInteger(lineStart) ||
    !Number.isSafeInteger(lineEnd) ||
    typeof name !== "string" ||
    typeof expectSrc !== "string"
  ) {
    return undefined;
  }
  return { handler, lineStart, lineEnd, name, expectSrc };
}

/** A webview `edit` message, read: the edit to apply, or why a well-addressed edit was refused. */
export type EditMessageRead = { edit: EditMessage } | { refused: string };

/**
 * Read an untrusted webview message as a param edit (ADR 0076 §5).
 *
 * `undefined` when it is not an `edit` message, or when its coordinates are not all present: that is
 * dropped silently, as it always was. An edit whose coordinates are present but whose value is not a
 * string, a finite number, `null` with `nullable: true` (a cleared nullable number field, BACKLOG
 * #5942), a list of strings for `handlers` (a route row, BACKLOG #5941) or a well-formed template
 * ({@link isTemplateValue}) is REFUSED with a reason, never
 * repaired and never dropped silently: a template the webview built wrong must not become a partial
 * write. A template is copied part by part, so nothing later can change what the engine is sent.
 */
export function readEditMessage(m: unknown): EditMessageRead | undefined {
  if (!isRecord(m) || m.command !== "edit") {
    return undefined;
  }
  const coords = readEditCoords(m);
  if (coords === undefined) {
    return undefined;
  }
  const raw = m.value;
  // A template's parts, copied, or null when the value is not exactly a well-formed template.
  const parts = isTemplateValue(raw) ? readTemplateParts(raw.parts) : null;
  let value: EditMessage["value"];
  if (typeof raw === "number" && !Number.isFinite(raw)) {
    // JSON has no infinity or NaN: JSON.stringify sends each as null, which the engine would write
    // as None, a different argument from the one typed (BACKLOG #5942).
    return {
      refused: `the Steps view sent "${coords.name}" as ${String(raw)}, which is not a finite number, so nothing was written`,
    };
  } else if (typeof raw === "string" || typeof raw === "number") {
    value = raw;
  } else if (raw === null && m.nullable === true) {
    // Only a cleared number field the page marked nullable (`data-nullable`) posts null; any other
    // null stays refused below, as it was before null could be sent at all.
    value = null;
  } else if (
    coords.name === "handlers" &&
    Array.isArray(raw) &&
    raw.every((h): h is string => typeof h === "string")
  ) {
    // A route row's handler list (BACKLOG #5941), copied so nothing later can change what is sent.
    value = [...raw];
  } else if (parts !== null) {
    value = templateValue(parts);
  } else {
    return {
      refused:
        `the Steps view sent a value for "${coords.name}" that is not text, a number or a template of ` +
        "text and field parts, so nothing was written",
    };
  }
  return { edit: { command: "edit", ...coords, value, ...readEditStamp(m) } };
}

/**
 * The page's stamp on an untrusted edit or pick message (BACKLOG #5943): the projection it was made on
 * and the row version it shows, each kept only when it is a safe integer. A missing or malformed stamp
 * leaves the message unrebased, never refused.
 */
export function readEditStamp(m: Record<string, unknown>): Pick<EditMessage, "projection" | "rowVer"> {
  const stamp: Pick<EditMessage, "projection" | "rowVer"> = {};
  if (typeof m.projection === "number" && Number.isSafeInteger(m.projection)) {
    stamp.projection = m.projection;
  }
  if (typeof m.rowVer === "number" && Number.isSafeInteger(m.rowVer)) {
    stamp.rowVer = m.rowVer;
  }
  return stamp;
}

/**
 * A webview request to pick an HL7 path into one part of a template (#237 step 3). The provider runs the
 * field picker, then writes {@link withPickedPath} as the argument's template. The picker produces a
 * `{path}` part, never Python source.
 */
export interface PickPartMessage extends EditCoords, Pick<EditMessage, "projection" | "rowVer"> {
  /** The template's parts as the webview holds them, unsaved edits included. */
  parts: TemplatePart[];
  /** The path part the pick replaces, or `parts.length` to append a new path part. */
  index: number;
}

/**
 * Read an untrusted webview `pickPart` message, or `undefined` when any field is missing or malformed.
 * `index` must name an existing PATH part, or be `parts.length` (append): a pick never overwrites text.
 */
export function readPickPartMessage(m: unknown): PickPartMessage | undefined {
  if (!isRecord(m) || m.command !== "pickPart") {
    return undefined;
  }
  const coords = readEditCoords(m);
  const parts = readTemplateParts(m.parts);
  const index = m.index;
  if (coords === undefined || parts === null || typeof index !== "number" || !Number.isInteger(index)) {
    return undefined;
  }
  const appends = index === parts.length;
  if (!appends && !(index >= 0 && index < parts.length && "path" in parts[index])) {
    return undefined;
  }
  return { ...coords, parts, index, ...readEditStamp(m) };
}

/** The path a pick into `parts` at `index` starts from: the part's current path, or "" when appending. */
export function pickPartSeed(parts: readonly TemplatePart[], index: number): string {
  const part = parts[index];
  return part !== undefined && "path" in part ? part.path : "";
}

/** `parts` with `path` picked into `index`: the path part there replaced, or a new one appended. */
export function withPickedPath(
  parts: readonly TemplatePart[],
  index: number,
  path: string,
): TemplatePart[] {
  const next = parts.map(copyTemplatePart);
  if (index >= next.length) {
    next.push({ path });
  } else {
    next[index] = { path };
  }
  return next;
}

// ---- phase 3 v2 editing: STRUCTURAL ops (insert / delete / move rows) --------------------------------

/**
 * The vocabulary actions the "add step" affordance offers, mapped to their scalar parameter names in
 * signature order. Only scalar-param actions appear in the simple add form; lookups and list-valued
 * actions (`split_field`, `db_lookup`, …) need expression arguments and are added via text — out of the
 * quick form (the engine still inserts them if a caller supplies the right spec).
 */
export const INSERTABLE_ACTIONS: Record<string, string[]> = {
  copy_field: ["src", "dst"],
  set_field: ["path", "value"],
  append_to_field: ["path", "suffix"],
  convert_case: ["path", "mode"],
  format_date: ["path", "out_fmt"],
  copy_segment: ["segment_id"],
  delete_segment: ["segment_id"],
};

// ---- toolbar insert (Corepoint-style top-of-lens Add, ADR 0076 §5 / BACKLOG #222) -------------------
//
// The toolbar Add inserts a TEMPLATE with default params (NO prompts) at the currently selected row, then
// lets the user edit the fields inline. Its catalog is exactly the {@link INSERTABLE_ACTIONS} keys — the
// scalar-param vocabulary actions. `split_field` / `code_lookup` are deliberately EXCLUDED: their
// list/dict-valued params are not inline-editable, so they remain text-editor-only (add them via "Open as
// Text"), the same rule the per-row edit path enforces (F6).

/** The dropdown order + friendly labels (single source of truth for both the `<option>`s and the tests).
 * Order mirrors the ADR 0076 §2 action table; labels reuse the SAME friendly names the rows show. */
export const INSERT_ACTION_LABELS: ReadonlyArray<{ value: string; label: string }> = [
  // Only the actions the engine inserts in their NATIVE, import-free form (ADR 0089 Phase A) are offered,
  // so every dropdown entry works on a native-API Handler with no `from messagefoundry import …`. The
  // wrapper-only verbs (append_to_field / convert_case / format_date / copy_segment) return once Phase B
  // recognizes + natively inserts their forms.
  "set_field",
  "copy_field",
  "delete_segment",
].map((value) => ({ value, label: ACTION_LABELS[value] }));

/** The DEFAULT template params filled for a toolbar insert (no InputBox prompts) — keyed by action, then
 * by the action's scalar param names (in signature order, mirroring {@link INSERTABLE_ACTIONS}). Empty
 * strings render as empty inline inputs the user then fills; `convert_case` seeds a valid `mode`. */
export const TOOLBAR_INSERT_DEFAULTS: Record<string, Record<string, string>> = {
  set_field: { path: "", value: "" },
  copy_field: { src: "", dst: "" },
  append_to_field: { path: "", suffix: "" },
  convert_case: { path: "", mode: "upper" },
  format_date: { path: "", out_fmt: "" },
  copy_segment: { segment_id: "" },
  delete_segment: { segment_id: "" },
};

/**
 * Build an insert_row spec for the toolbar Add: a NEW vocabulary `action` (seeded with its default
 * template params) inserted relative to the SELECTED anchor row (pure; unit-testable). The POSITION is
 * derived from the anchor's kind — a `send` row is the handler's return, so a new action must precede it
 * (`before`); every other row inserts `after`. The anchor's projection-time source is carried as
 * `expect_src` so the insertion is refused on a stale coordinate (F7). Reuses {@link buildInsertRequest}.
 */
export function buildToolbarInsertRequest(
  anchor: {
    handler: string;
    lineStart: number;
    lineEnd: number;
    expectSrc?: string;
    kind: RowKind;
    appended?: boolean;
    scaffold?: string;
  },
  action: string,
  position?: "before" | "after",
): InsertRequest {
  const params = { ...(TOOLBAR_INSERT_DEFAULTS[action] ?? {}) };
  // An EXPLICIT position (the row context menu's "Insert before"/"Insert after") wins; otherwise DERIVE it
  // from whether the anchor is a terminal RETURN (the toolbar Add, which passes none) — a new action must
  // precede a return/footer, but may FOLLOW a mid-body append send (ADR 0104). Both callers ride the same
  // `insert_row` engine path (no second surface).
  const pos: "before" | "after" = position ?? (isReturnRow(anchor) ? "before" : "after");
  return buildInsertRequest(anchor, action, params, pos);
}

/**
 * The anchor row and position an insert relative to the row at `anchorLineStart` is requested at (pure;
 * the webview mirrors it). An insert AFTER an `if`/`elif`/`else`/`for` header would land directly after
 * the header line at the header's own indent, which the engine's re-parse refuses as an indentation
 * failure (BACKLOG #5839). The Steps view draws the block's body right below its header, so "after the
 * header" is requested as "before the block's first body row" (the body's suite id is the header's line
 * number), which the engine indents into the body. Every other anchor and position comes back unchanged.
 * A blank-only body row (an unformatted module's blank line after the header) is skipped: the engine
 * takes an insert's indent from the anchor's first non-blank line, which for such a row is the header.
 * Null when no row starts at `anchorLineStart`, or a header has no body row to anchor on. An `elif` /
 * `else` clause insert must keep the `if` row as its anchor, so its callers do not route it through here.
 */
export function resolveInsertAnchor<
  T extends { lineStart: number; kind: RowKind; suite: string; control?: string; expectSrc?: string },
>(
  rows: readonly T[],
  anchorLineStart: number,
  position: "before" | "after",
): { anchor: T; position: "before" | "after" } | null {
  const anchor = rows.find((r) => r.lineStart === anchorLineStart);
  if (!anchor) {
    return null;
  }
  const isHeader =
    anchor.kind === "control" && anchor.control !== undefined && anchor.control !== "raise";
  if (position !== "after" || !isHeader) {
    return { anchor, position };
  }
  const bodySuite = String(anchor.lineStart);
  const first = rows.find((r) => r.suite === bodySuite && (r.expectSrc ?? "x").trim() !== "");
  return first ? { anchor: first, position: "before" } : null;
}

// ---- ADR 0106 grouped Add menu (the full palette) ----------------------------------------------------
//
// ADD_MENU_CATALOG is the SINGLE source of truth for the grouped <optgroup> select, the right-click
// submenu, and the tests. Each item names the lens op it requests and the inputs the provider gathers
// (a picker / input / fixed choice) before building the edit; a no-prompt item seeds default params and
// is filled inline. #26 holds: every item requests a NATIVE-code insert the lens recognizes — no
// declarative logic is executed.

export type AddMenuGroup = "Transform" | "Translate & lookup" | "Structure & flow" | "Diagnostics";

/** One input the Add flow gathers before building the edit. `field` is the edit-dict key it fills. */
export interface PromptSpec {
  field: string;
  label: string;
  kind: "text" | "codeset" | "destination" | "choice";
  choices?: readonly string[]; // kind === "choice"
  optional?: boolean;
  expr?: boolean; // wrap the gathered value as `{expr: <value>}` (a Name / numeric / expression arg)
  placeholder?: string;
}

/** One grouped Add-menu item. Exactly one op-discriminator field (`action`/`template`/`clause`) is set. */
export interface AddMenuItem {
  id: string;
  label: string;
  group: AddMenuGroup;
  op: "insert_row" | "template" | "insert_clause" | "insert_comment" | "insert_code_lookup" | "insert_send";
  action?: string; // op === "insert_row"
  template?: string; // op === "template"
  clause?: "elif" | "else"; // op === "insert_clause"
  assignVar?: boolean; // op === "insert_row" lookups that bind a var (the "var" prompt → assign_to)
  seed?: Record<string, ParamValue>; // op === "insert_row": default params for a no-prompt inline-fill
  prompts: PromptSpec[];
  anchorConstraint?: "if_chain"; // Else / Else If: only valid on an if-chain anchor
  // Which element ROLE the item may be inserted into (ADR 0076 D.6). Absent means HANDLER ONLY -- the
  // safe default, since every pre-Amendment-D item authors a transform verb, a lookup, a diagnostic or an
  // outbound send, none of which belongs in a router. A router stays pure destination-selection, and the
  // engine refuses those ops inside one; scoping the palette means the user never meets that refusal.
  roles?: readonly ("handler" | "router")[];
}

const IF_OPERATORS = ["exists", "equals", "not_equals", "contains"] as const;

export const ADD_MENU_CATALOG: readonly AddMenuItem[] = [
  // --- Transform: scalar/string params filled inline (no prompt) ---
  { id: "set_field", label: "Set Field", group: "Transform", op: "insert_row", action: "set_field", seed: { path: "", value: "" }, prompts: [] },
  { id: "copy_field", label: "Copy Field", group: "Transform", op: "insert_row", action: "copy_field", seed: { src: "", dst: "" }, prompts: [] },
  { id: "trim_field", label: "Trim Field", group: "Transform", op: "insert_row", action: "trim_field", seed: { path: "" }, prompts: [] },
  { id: "replace_literal", label: "Replace", group: "Transform", op: "insert_row", action: "replace_literal", seed: { path: "", old: "", new: "" }, prompts: [] },
  { id: "date_diff_field", label: "Date Diff", group: "Transform", op: "insert_row", action: "date_diff_field", seed: { start_path: "", end_path: "", dst: "" }, prompts: [] },
  { id: "format_date", label: "Format Date", group: "Transform", op: "insert_row", action: "format_date", seed: { path: "", out_fmt: "" }, prompts: [] },
  { id: "copy_segment", label: "Copy Segment", group: "Transform", op: "insert_row", action: "copy_segment", seed: { segment_id: "" }, prompts: [] },
  { id: "delete_segment", label: "Delete Segment", group: "Transform", op: "insert_row", action: "delete_segment", seed: { segment_id: "" }, prompts: [] },
  { id: "add_segment", label: "Insert Segment", group: "Transform", op: "insert_row", action: "add_segment", seed: { line: "" }, prompts: [] },
  { id: "add_repetition", label: "Add Repetition", group: "Transform", op: "insert_row", action: "add_repetition", seed: { path: "", value: "" }, prompts: [] },
  // --- Transform: numeric / list params gathered at insert (rendered as raw exprs, not string literals) ---
  {
    id: "substring_field", label: "Substring Field", group: "Transform", op: "insert_row", action: "substring_field",
    prompts: [
      { field: "path", label: "Field path", kind: "text", placeholder: "PID-3.1" },
      { field: "start", label: "Start index", kind: "text", expr: true, placeholder: "0" },
      { field: "end", label: "End index", kind: "text", expr: true, placeholder: "6" },
    ],
  },
  {
    id: "pad_field", label: "Pad Field", group: "Transform", op: "insert_row", action: "pad_field",
    prompts: [
      { field: "path", label: "Field path", kind: "text", placeholder: "PID-3.1" },
      { field: "width", label: "Width", kind: "text", expr: true, placeholder: "10" },
    ],
  },
  {
    id: "arith_field", label: "Arith", group: "Transform", op: "insert_row", action: "arith_field",
    prompts: [
      { field: "path", label: "Field path", kind: "text", placeholder: "OBX-5" },
      { field: "op", label: "Operator", kind: "choice", choices: ["+", "-", "*", "/"] },
      { field: "operand", label: "Operand", kind: "text", expr: true, placeholder: "2.20462" },
    ],
  },
  {
    id: "split_field", label: "Split Field", group: "Transform", op: "insert_row", action: "split_field",
    prompts: [
      { field: "src", label: "Source field", kind: "text", placeholder: "PID-5" },
      { field: "sep", label: "Separator", kind: "text", placeholder: "^" },
      { field: "dests", label: "Destination fields (Python list)", kind: "text", expr: true, placeholder: '["PID-5.1", "PID-5.2"]' },
    ],
  },
  // --- Translate & lookup ---
  {
    id: "code_lookup", label: "Code Lookup", group: "Translate & lookup", op: "insert_code_lookup",
    prompts: [
      { field: "code_set", label: "Code set", kind: "codeset" },
      { field: "path", label: "Field path", kind: "text", placeholder: "PID-8" },
      { field: "default", label: "Default (on a miss, optional)", kind: "text", optional: true },
    ],
  },
  {
    id: "db_lookup", label: "DB Lookup", group: "Translate & lookup", op: "insert_row", action: "db_lookup",
    assignVar: true, seed: { params: { expr: "{}" } },
    prompts: [
      { field: "var", label: "Assign result to", kind: "text", placeholder: "row" },
      // db_lookup / fhir_lookup connections live in [egress].allowed_db / allowed_http, NOT the outbound
      // graph — so this is free text (an outbound picker would offer the wrong, message-sending set).
      { field: "connection", label: "DB connection ([egress].allowed_db)", kind: "text", placeholder: "MPI" },
      { field: "statement", label: "SQL statement", kind: "text", placeholder: "select 1" },
    ],
  },
  {
    id: "fhir_lookup", label: "FHIR Lookup", group: "Translate & lookup", op: "insert_row", action: "fhir_lookup",
    // #1243 removed the flat '?'-query, so structured params= is the ONLY way to express a search and the
    // row must carry one -- without the seed the Add menu could emit a read-by-id only, and a placeholder
    // teaching "Patient?identifier=X" generated a Handler the engine refuses on its first run.
    assignVar: true, seed: { params: { expr: "{}" } },
    prompts: [
      { field: "var", label: "Assign result to", kind: "text", placeholder: "pat" },
      { field: "connection", label: "FHIR connection ([egress].allowed_http)", kind: "text", placeholder: "epic" },
      { field: "query", label: "FHIR path (search fields go in params)", kind: "text", placeholder: "Patient" },
    ],
  },
  // --- Structure & flow ---
  {
    id: "if", label: "If", group: "Structure & flow", op: "template", template: "if",
    roles: ["handler", "router"],
    prompts: [
      { field: "field", label: "Field path", kind: "text", placeholder: "PID-3.1" },
      { field: "operator", label: "Condition", kind: "choice", choices: IF_OPERATORS },
      { field: "value", label: "Value", kind: "text", optional: true },
    ],
  },
  {
    id: "elif", label: "Else If", group: "Structure & flow", op: "insert_clause", clause: "elif", anchorConstraint: "if_chain",
    roles: ["handler", "router"],
    prompts: [
      { field: "field", label: "Field path", kind: "text", placeholder: "PID-3.1" },
      { field: "operator", label: "Condition", kind: "choice", choices: IF_OPERATORS },
      { field: "value", label: "Value", kind: "text", optional: true },
    ],
  },
  { id: "else", label: "Else", group: "Structure & flow", op: "insert_clause", clause: "else", anchorConstraint: "if_chain", roles: ["handler", "router"], prompts: [] },
  {
    id: "for_each", label: "For Each", group: "Structure & flow", op: "template", template: "for_each",
    roles: ["handler", "router"],
    prompts: [{ field: "segment_id", label: "Segment id", kind: "text", placeholder: "OBX" }],
  },
  { id: "filter", label: "Filter", group: "Structure & flow", op: "template", template: "filter", prompts: [] },
  {
    // ADR 0076 Amendment D: the router's routing return. It carries HANDLER names -- a different
    // namespace from Send's outbound-connection names, at a different pipeline stage (D.5) -- so it is a
    // separate item with its own prompt, never a re-labelled Send.
    id: "route", label: "Route To", group: "Structure & flow", op: "template", template: "route",
    roles: ["router"],
    prompts: [{ field: "handlers", label: "Handler name(s), comma-separated", kind: "text", placeholder: "oru_relay" }],
  },
  {
    id: "raise", label: "Raise", group: "Structure & flow", op: "template", template: "raise",
    roles: ["handler", "router"],
    prompts: [
      { field: "exc_type", label: "Exception", kind: "choice", choices: ["ValueError", "RuntimeError"] },
      { field: "message", label: "Message", kind: "text", placeholder: "bad MRN" },
    ],
  },
  {
    // ADR 0104 fan-out: Add→Send authors the accumulator idiom (`sends.append(Send(dest, msg))` +
    // managed `sends = []`/`return sends` scaffold), NOT a `return Send(...)`. The engine's `insert_send`
    // op lays the scaffold in a fresh handler or appends into an existing accumulator.
    id: "send", label: "Send", group: "Structure & flow", op: "insert_send",
    prompts: [{ field: "destination", label: "Destination", kind: "destination" }],
  },
  {
    id: "comment", label: "Comment", group: "Structure & flow", op: "insert_comment",
    roles: ["handler", "router"],
    prompts: [{ field: "text", label: "Comment", kind: "text" }],
  },
  // --- Diagnostics (editable after insert, ADR 0106 §5 K — filled inline) ---
  { id: "log_note", label: "Log Note", group: "Diagnostics", op: "insert_row", action: "log_note", seed: { template: "" }, prompts: [] },
  { id: "checkpoint", label: "Checkpoint", group: "Diagnostics", op: "insert_row", action: "checkpoint", seed: { label: "" }, prompts: [] },
];

/** The catalog keyed by id — the provider's untrusted-input allowlist (the `insertItem` message's itemId). */
export const ADD_MENU_BY_ID: Readonly<Record<string, AddMenuItem>> = Object.fromEntries(
  ADD_MENU_CATALOG.map((item) => [item.id, item]),
);

/** Whether an Add-menu item may be inserted into an element of `role` (see {@link AddMenuItem.roles}). */
export function itemAllowedInRole(item: AddMenuItem, role: "handler" | "router"): boolean {
  return (item.roles ?? ["handler"]).includes(role);
}

/**
 * The catalog grouped in stable order — for the grouped <optgroup> select + the right-click submenu.
 *
 * The palette is rendered once per DOCUMENT but a document may hold both handlers and routers, so every
 * item is emitted and the ones outside the selected row's role are marked (`roleScope`) for the webview
 * to disable — the same shape the `if_chain` anchor constraint already uses. Groups that end up entirely
 * out of scope are still emitted, so the menu's shape does not jump as the selection moves.
 */
export function addMenuGroups(): { group: AddMenuGroup; items: AddMenuItem[] }[] {
  const order: AddMenuGroup[] = ["Transform", "Translate & lookup", "Structure & flow", "Diagnostics"];
  return order.map((group) => ({ group, items: ADD_MENU_CATALOG.filter((i) => i.group === group) }));
}

/** The catalog restricted to what `role` may author — the pure answer AC-R5 asserts against. */
export function paletteFor(role: "handler" | "router"): AddMenuItem[] {
  return ADD_MENU_CATALOG.filter((item) => itemAllowedInRole(item, role));
}

/** The `data-role-scope` attribute value for an item: the roles it is valid in, space-separated. */
export function roleScopeAttr(item: AddMenuItem): string {
  return (item.roles ?? ["handler"]).join(" ");
}

/**
 * Build the `lens rewrite` edit for a chosen Add-menu item + the values the provider gathered (pure;
 * unit-testable). `values` maps each prompt's `field` to its gathered string; a no-prompt item leaves it
 * empty and uses `item.seed`. The POSITION follows the toolbar-Add rule (a `send` anchor → `before`).
 * The anchor's projection-time source rides as `expect_src` (F7). Never runs a picker — that is the
 * provider's job before it calls this.
 */
export function buildAddMenuRequest(
  item: AddMenuItem,
  anchor: {
    handler: string;
    lineStart: number;
    lineEnd: number;
    expectSrc?: string;
    kind: RowKind;
    appended?: boolean;
    scaffold?: string;
  },
  values: Record<string, string>,
  position?: "before" | "after",
): StructuralRequest {
  const pos: "before" | "after" = position ?? (isReturnRow(anchor) ? "before" : "after");
  const base = { handler: anchor.handler, line_start: anchor.lineStart, line_end: anchor.lineEnd };
  const withExpect = <T extends { expect_src?: string }>(req: T): T => {
    if (anchor.expectSrc !== undefined) {
      req.expect_src = anchor.expectSrc;
    }
    return req;
  };
  const promptByField = new Map(item.prompts.map((p) => [p.field, p]));
  const paramValue = (field: string): ParamValue => {
    const v = values[field] ?? "";
    return promptByField.get(field)?.expr ? { expr: v } : v;
  };

  switch (item.op) {
    case "insert_row": {
      const params: Record<string, ParamValue> = { ...(item.seed ?? {}) };
      let assignTo: string | undefined;
      for (const p of item.prompts) {
        if (item.assignVar && p.field === "var") {
          assignTo = values[p.field];
          continue;
        }
        if (!(p.optional && !values[p.field])) {
          params[p.field] = paramValue(p.field);
        }
      }
      const req: InsertRequest = { ...base, op: "insert_row", position: pos, action: item.action ?? "", params };
      if (assignTo) {
        req.assign_to = assignTo;
      }
      return withExpect(req);
    }
    case "template": {
      const req: TemplateRequest = { ...base, op: "template", position: pos, template: item.template ?? "" };
      if (values.field) req.field = values.field;
      if (values.operator) req.operator = values.operator;
      if (values.value !== undefined && values.value !== "") req.value = values.value;
      if (values.test) req.test = values.test;
      if (values.segment_id) req.segment_id = values.segment_id;
      if (values.exc_type) req.exc_type = values.exc_type;
      if (values.message !== undefined && values.message !== "") req.message = values.message;
      if (values.destination) req.destination = values.destination;
      // `route` gathers its handler names as one comma-separated field; split + trim here so the engine
      // receives the list its template validates, and drop empties so a trailing comma is not a name.
      if (values.handlers !== undefined) {
        const names = values.handlers
          .split(",")
          .map((h) => h.trim())
          .filter((h) => h.length > 0);
        if (names.length > 0) req.handlers = names;
      }
      return withExpect(req);
    }
    case "insert_clause": {
      const req: InsertClauseRequest = { ...base, op: "insert_clause", clause: item.clause ?? "else" };
      if (values.field) req.field = values.field;
      if (values.operator) req.operator = values.operator;
      if (values.value !== undefined && values.value !== "") req.value = values.value;
      if (values.test) req.test = values.test;
      return withExpect(req);
    }
    case "insert_comment": {
      const req: InsertCommentRequest = { ...base, op: "insert_comment", position: pos, text: values.text ?? "" };
      return withExpect(req);
    }
    case "insert_code_lookup": {
      const req: InsertCodeLookupRequest = {
        ...base,
        op: "insert_code_lookup",
        position: pos,
        code_set: values.code_set ?? "",
        path: values.path ?? "",
      };
      if (values.var) req.var = values.var;
      if (values.default) req.default = values.default;
      return withExpect(req);
    }
    case "insert_send": {
      // ADR 0104 fan-out — an accumulator `sends.append(Send(dest, msg))`. Position follows the same
      // return-aware rule (append after a mid-body step, before a terminal return/footer).
      const req: InsertSendRequest = {
        ...base,
        op: "insert_send",
        position: pos,
        destination: values.destination ?? "",
      };
      return withExpect(req);
    }
  }
}

/**
 * Build the `add_destination` edit for the per-row "+ dest" button (pure; unit-testable). The anchor is
 * the send row the user clicked; `destination` is the new outbound. The engine appends into an existing
 * accumulator or converts a `return Send(...)` / `return [...]` up to the accumulator idiom (ADR 0104).
 */
export function buildAddDestinationRequest(
  anchor: {
    handler: string;
    lineStart: number;
    lineEnd: number;
    expectSrc?: string;
    kind: RowKind;
    appended?: boolean;
    scaffold?: string;
  },
  destination: string,
): AddDestinationRequest {
  const req: AddDestinationRequest = {
    handler: anchor.handler,
    line_start: anchor.lineStart,
    line_end: anchor.lineEnd,
    op: "add_destination",
    position: isReturnRow(anchor) ? "before" : "after",
    destination,
  };
  if (anchor.expectSrc !== undefined) {
    req.expect_src = anchor.expectSrc;
  }
  return req;
}

// ---- row context menu (right-click, BACKLOG #222 follow-up to ADR 0100) ------------------------------
//
// The right-click menu is a NEW SURFACE onto the EXISTING row operations — it posts the same
// `insertToolbar` / `deleteRow` / `moveTo` (via walkMove) messages the toolbar Add and the per-row ↑/↓/🗑
// buttons already post (no second execution path). These two pure helpers are the source of truth (the
// enablement matrix + the server-rendered menu template); the webview mirrors the enablement and renders
// the template it positions on right-click. Copy/Cut/Paste stay keyboard-served (out of this menu).

/** Which context-menu items are enabled for a row (pure; the webview greys the rest). */
export interface ContextMenuEnablement {
  insertBefore: boolean;
  insertAfter: boolean;
  deleteRow: boolean;
  moveUp: boolean;
  moveDown: boolean;
  // ADR 0104 fan-out: "Add destination" — only on a real send row (never the `return []` filter).
  addDestination: boolean;
}

/**
 * The enable/disable state of each row context-menu item for a given row (pure; unit-testable). Rules:
 * Insert BEFORE is always available; Insert AFTER is suppressed on a `send` row (a step after the return
 * would be dead code — the same reason {@link buildToolbarInsertRequest} derives `before` for a send);
 * Delete is offered only on an editable `action`/`lookup`/`send` row (a `code`/`control` row is read-only
 * — the §4 degradation ladder); Move up/down follow the ↑/↓ walk (`canMoveUp`/`canMoveDown` come from
 * {@link walkMove} returning a destination, so a suite edge / non-movable / sole-child row greys them).
 */
export function contextMenuEnablement(
  row: {
    kind: RowKind;
    appended?: boolean;
    scaffold?: string;
    filtered?: boolean;
    pragma?: boolean;
    action?: string;
  },
  ctx: { canMoveUp: boolean; canMoveDown: boolean },
): ContextMenuEnablement {
  return {
    // On an elif/else header the webview greys the items in it that would split the if-chain, all but
    // Comment, which the engine writes above the clause; the submenu itself stays available.
    insertBefore: true,
    // Insert AFTER is suppressed on a terminal return (a returned send OR the `return sends` footer) — a
    // step after it is dead code — but ALLOWED on a mid-body `sends.append(...)` (ADR 0104), which is a
    // normal step, not a return. A Router's `route` row is a return ({@link isReturnRow}).
    insertAfter: !isReturnRow(row),
    deleteRow: isRowMutable(row) && !isBindingRead(row),
    moveUp: ctx.canMoveUp && !isBindingRead(row),
    moveDown: ctx.canMoveDown && !isBindingRead(row),
    // ADR 0104 fan-out: add another destination — on any real send (returned or appended), never the filter.
    addDestination: row.kind === "send" && row.filtered !== true,
  };
}

/** A webview → provider structural-op message (delete/move a row, or begin the add-row flow). */
export interface StructuralMessage {
  command: "deleteRow" | "moveRow" | "insertRow" | "moveTo";
  handler: string;
  lineStart: number;
  lineEnd: number;
  direction?: "up" | "down"; // moveRow only
  // moveTo (drag-and-drop) only — the DESTINATION anchor row + which side of it the moved block lands. The
  // anchor is a direct member of the LANDING suite (for a header "into" drop it is the body's first row).
  toLineStart?: number;
  toLineEnd?: number;
  toPosition?: "before" | "after";
  // moveTo only — the landing suite id the client intended (a header line number as a string, or the def
  // line for top level). Carried to `lens rewrite` as `to_suite` so the engine refuses a stale/mis-targeted
  // cross-suite drop (the destination analog of `expect_src`). Optional — an older client omits it.
  toSuite?: string;
  // The target row's PROJECTION-TIME source, echoed from `data-expect-src` and carried to `lens rewrite`
  // as `expect_src` so a structural op on a stale coordinate is refused, not mis-applied (F7).
  expectSrc?: string;
}

/** The `lens rewrite` spec for a delete_row op. */
export interface DeleteRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "delete_row";
  expect_src?: string;
}

/**
 * The `lens rewrite` spec for a move_row op — one of two forms, exactly one populated:
 *  - adjacent swap: `direction` ("up"/"down"), the ↑/↓ buttons; or
 *  - drag-to-target: `to_line_start`/`to_line_end` (the destination sibling row) + `to_position`
 *    ("before"/"after"), the drag-and-drop reorder. The engine routes on `to_line_start` presence.
 */
export interface MoveRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "move_row";
  direction?: "up" | "down";
  to_line_start?: number;
  to_line_end?: number;
  to_position?: "before" | "after";
  // The landing suite id the drag intended — the engine refuses a stale/mis-targeted cross-suite drop
  // (the destination analog of `expect_src`). Present only on the drag-to-target form, and only when the
  // client supplied it (keeps the deepStrictEqual mapping test's no-toSuite payload byte-identical).
  to_suite?: string;
  expect_src?: string;
}

/** A value in an inserted call's params: a scalar literal, or a raw `{expr: <source>}` for a Name /
 * expression argument (a code-set table Name, a db params dict, a numeric literal, a split_field list). */
export type ParamValue = string | { expr: string };

/** The `lens rewrite` spec for an insert_row op. */
export interface InsertRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "insert_row";
  position: "before" | "after";
  action: string;
  params: Record<string, ParamValue>;
  // db_lookup / fhir_lookup bind their result: `<var> = <call>` (ADR 0106 §5 J). Absent for actions.
  assign_to?: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for a `template` op (ADR 0106 §5 A — If / For Each / Filter / Raise / Send). */
export interface TemplateRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "template";
  position: "before" | "after";
  template: string;
  field?: string; // if / elif: structured test
  operator?: string;
  value?: string;
  test?: string; // if / elif: raw test escape
  segment_id?: string; // for_each
  exc_type?: string; // raise
  message?: string;
  destination?: string; // send
  handlers?: string[]; // route (ADR 0076 Amendment D) — HANDLER names, never outbound connections
  expect_src?: string;
}

/** The `lens rewrite` spec for an `insert_clause` op (ADR 0106 §5 D — Else If / Else clause-append). */
export interface InsertClauseRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "insert_clause";
  clause: "elif" | "else";
  field?: string;
  operator?: string;
  value?: string;
  test?: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for an `insert_comment` op (ADR 0106 §5 L). */
export interface InsertCommentRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "insert_comment";
  position: "before" | "after";
  text: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for an `insert_code_lookup` op (ADR 0106 §5 I — Code Lookup + code-set binding). */
export interface InsertCodeLookupRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "insert_code_lookup";
  position: "before" | "after";
  code_set: string;
  path: string;
  var?: string;
  default?: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for a paste_block op — insert the captured `block` at the anchor, re-indented
 * to the anchor's suite by the engine. `position` follows the toolbar-Add rule (send → before, else after). */
export interface PasteRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "paste_block";
  position: "before" | "after";
  block: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for an `insert_send` op (ADR 0104 fan-out — add an accumulator
 * `sends.append(Send(dest, msg))`, laying `sends = []`/`return sends` scaffold in a fresh handler). The
 * authored form is native Python the lens re-recognizes as an editable send row (#26-clean). */
export interface InsertSendRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "insert_send";
  position: "before" | "after";
  destination: string;
  expect_src?: string;
}

/** The `lens rewrite` spec for an `add_destination` op (ADR 0104 fan-out — the per-row "+ dest" button):
 * add one more destination to a send, converting a `return Send(...)` / `return [...]` up to the
 * accumulator idiom (preserving each existing Send verbatim) when the handler is not already one. */
export interface AddDestinationRequest {
  handler: string;
  line_start: number;
  line_end: number;
  op: "add_destination";
  position: "before" | "after";
  destination: string;
  expect_src?: string;
}

export type StructuralRequest =
  | DeleteRequest
  | MoveRequest
  | InsertRequest
  | PasteRequest
  | TemplateRequest
  | InsertClauseRequest
  | InsertCommentRequest
  | InsertCodeLookupRequest
  | InsertSendRequest
  | AddDestinationRequest;

/**
 * The lens ops that change LINE COUNTS — after any of them every row coordinate the webview held is
 * stale, so the provider MUST force a full re-projection (re-run `lens parse` on the NEW buffer and
 * rebuild the webview) rather than batch a queued param edit on stale coordinates (ADR 0076 §5 v2).
 */
export const STRUCTURAL_OPS: ReadonlySet<string> = new Set([
  "delete_row",
  "insert_row",
  "move_row",
  "paste_block",
  // ADR 0106 inserts — all change line counts, so each forces a full re-projection.
  "template",
  "insert_clause",
  "insert_comment",
  "insert_code_lookup",
  // ADR 0104 fan-out inserts.
  "insert_send",
  "add_destination",
]);

/** Whether an op invalidates every row coordinate (structural) and so forces a re-projection. */
export function opForcesReprojection(op: string): boolean {
  return STRUCTURAL_OPS.has(op);
}

/** Map a delete-row message to the engine's `lens rewrite` delete_row spec (pure; unit-testable). */
export function buildDeleteRequest(msg: StructuralMessage): DeleteRequest {
  const req: DeleteRequest = {
    handler: msg.handler,
    line_start: msg.lineStart,
    line_end: msg.lineEnd,
    op: "delete_row",
  };
  if (msg.expectSrc !== undefined) {
    req.expect_src = msg.expectSrc;
  }
  return req;
}

/** Map a move-row message to the engine's `lens rewrite` move_row spec (pure; unit-testable). */
export function buildMoveRequest(msg: StructuralMessage): MoveRequest {
  if (msg.direction !== "up" && msg.direction !== "down") {
    throw new Error("moveRow requires direction 'up' or 'down'");
  }
  const req: MoveRequest = {
    handler: msg.handler,
    line_start: msg.lineStart,
    line_end: msg.lineEnd,
    op: "move_row",
    direction: msg.direction,
  };
  if (msg.expectSrc !== undefined) {
    req.expect_src = msg.expectSrc;
  }
  return req;
}

/**
 * Map a drag-and-drop drop message to the engine's `lens rewrite` move_row spec (the drag-to-target form;
 * pure, unit-testable). `toLineStart`/`toLineEnd` name the destination anchor row; `toPosition` names the
 * side it lands. A CROSS-suite drop also carries `toSuite` (the landing suite id) as the engine's
 * destination stale-guard. The moved row's projection-time source rides as `expect_src` (F7 stale guard).
 */
export function buildMoveToRequest(msg: StructuralMessage): MoveRequest {
  if (
    typeof msg.toLineStart !== "number" ||
    (msg.toPosition !== "before" && msg.toPosition !== "after")
  ) {
    throw new Error("moveTo requires toLineStart and toPosition 'before' or 'after'");
  }
  const req: MoveRequest = {
    handler: msg.handler,
    line_start: msg.lineStart,
    line_end: msg.lineEnd,
    op: "move_row",
    to_line_start: msg.toLineStart,
    to_line_end: msg.toLineEnd ?? msg.toLineStart,
    to_position: msg.toPosition,
  };
  // Copied ONLY when defined so a caller that passes no toSuite (the existing mapping test) keeps a payload
  // with no to_suite key — backward-compatible with the engine's "absent → skip the destination guard".
  if (msg.toSuite !== undefined) {
    req.to_suite = msg.toSuite;
  }
  if (msg.expectSrc !== undefined) {
    req.expect_src = msg.expectSrc;
  }
  return req;
}

// ---- cross-suite drag-and-drop: the pure drop resolver (ADR 0076 §5 v2 / #222 cross-suite) ----------
//
// The DROP UX must let the user UNAMBIGUOUSLY choose the LANDING SUITE — especially the classic for-header
// ambiguity ("first statement INSIDE the loop" vs "after the whole loop at the outer level"). These pure
// helpers are the SOURCE OF TRUTH for that resolution; the inline stepsView.ts <script> mirrors them (it
// cannot import across the webview boundary, the same pattern canDrop/dropSide already follow). A drop
// JOINS the landing suite at the landing indent; the engine re-derives the real suite + re-indents, so a
// stale/malformed client coordinate is refused, never mis-applied.

/** A row as the drop resolver sees it — derived from the row view-model / the <li> dataset. */
export interface RowDropContext {
  handler: string;
  lineStart: number;
  lineEnd: number;
  nesting: number;
  suite: string;
  kind: RowKind;
  draggable: boolean;
  // ADR 0104 fan-out flags (read from the DOM datasets) so {@link isReturnRow} distinguishes a mid-body
  // append send (a two-zone drop target that emits an after-slot) from a terminal return / scaffold footer
  // (clamps to before, no after-slot). Absent → treated as a return, unchanged.
  appended?: boolean;
  scaffold?: string;
  // A draggable if/for HEADER row (elif/else are neither draggable nor a target). It gets the tri-zone
  // hit-test (before-outer / into-body / after-outer); a leaf gets the two-zone before/after.
  isControlHeader: boolean;
  // The control keyword (control rows only) — lets {@link insertionBarAnchor} recognize an `elif`/`else`
  // CONTINUATION of an `if` when walking a dropped-after block to its visual bottom. Undefined on a leaf.
  control?: "if" | "elif" | "else" | "for";
}

/** Where a drop resolves to: the anchor row + side, plus the landing suite id and its indent depth. */
export interface DropResolution {
  anchorLineStart: number;
  anchorLineEnd: number;
  toPosition: "before" | "after";
  toSuite: string;
  landingDepth: number;
}

/**
 * Whether `target` can accept a drop of `drag` (pure). Widened from the same-suite rule to: same handler,
 * not itself, target draggable, target is NOT a read-only `code` row, and target is NOT inside the
 * dragged block's own [start, end] span (so a block can't be dropped into itself). NO same-suite
 * requirement — the headline cross-suite move.
 *
 * The `code`-row rule is NOT redundant with `target.draggable`: {@link renderRowHtml} marks a `code` row
 * draggable ON PURPOSE, purely so a drag ATTEMPT can be intercepted and answered with "edit it in the
 * code editor" (see the comment at renderRowHtml, "never treats a code row as a drop target"). Without
 * this line the model contradicted that stated contract while the webview mirror (`canDrop` in
 * `media/stepsWebview.js`) honoured it — the one divergence `src/test/suite/steps-mirror.test.ts`
 * found (BACKLOG #1758).
 */
export function canDropRow(drag: RowDropContext, target: RowDropContext): boolean {
  return (
    target !== drag &&
    target.draggable &&
    target.kind !== "code" &&
    target.handler === drag.handler &&
    !(drag.lineStart <= target.lineStart && target.lineStart <= drag.lineEnd)
  );
}

/**
 * Resolve a drop over `target` at vertical `pointerFraction` (0 = top edge … 1 = bottom edge) to its
 * landing suite + anchor (pure; unit-tested). Returns null if the drop is illegal (see {@link canDropRow}).
 *
 * A control HEADER row uses a TRI-ZONE hit-test that resolves the for-header ambiguity EXPLICITLY:
 *  - top third    → BEFORE the whole block at the OUTER level (anchor = the header, before);
 *  - middle third → INTO the body as its FIRST statement (anchor = the body's first row, before; one level
 *    deeper) — the "first inside the loop" gesture, at the header itself;
 *  - bottom third → AFTER the whole block at the OUTER level (anchor = the header, after).
 * A leaf keeps the two-zone model (pointer half); a send/return clamps to `before` (a block never lands
 * after the return as dead code). `rows` is the flat handler row list — used to find a header's body's
 * first row (the row whose suite id equals the header's line number).
 */
export function resolveDrop(
  drag: RowDropContext,
  target: RowDropContext,
  pointerFraction: number,
  rows: readonly RowDropContext[],
): DropResolution | null {
  if (!canDropRow(drag, target)) {
    return null;
  }
  if (target.isControlHeader) {
    if (pointerFraction < 1 / 3) {
      return {
        anchorLineStart: target.lineStart,
        anchorLineEnd: target.lineEnd,
        toPosition: "before",
        toSuite: target.suite,
        landingDepth: target.nesting,
      };
    }
    if (pointerFraction > 2 / 3) {
      return {
        anchorLineStart: target.lineStart,
        anchorLineEnd: target.lineEnd,
        toPosition: "after",
        toSuite: target.suite,
        landingDepth: target.nesting,
      };
    }
    // Middle → into the body. The body's suite id IS this header's line number; its first row is the anchor.
    const bodySuiteId = String(target.lineStart);
    const first = rows.find((r) => r.suite === bodySuiteId);
    if (!first) {
      return null; // no body row to anchor against (an empty body is not a drop target)
    }
    return {
      anchorLineStart: first.lineStart,
      anchorLineEnd: first.lineEnd,
      toPosition: "before",
      toSuite: bodySuiteId,
      landingDepth: target.nesting + 1,
    };
  }
  // A terminal return / scaffold footer clamps to `before` (a block never lands after the return as dead
  // code); a mid-body append send (ADR 0104) gets the normal two-zone before/after like any leaf.
  const toPosition: "before" | "after" = isReturnRow(target)
    ? "before"
    : pointerFraction > 0.5
      ? "after"
      : "before";
  return {
    anchorLineStart: target.lineStart,
    anchorLineEnd: target.lineEnd,
    toPosition,
    toSuite: target.suite,
    landingDepth: target.nesting,
  };
}

/**
 * The scope-pill label for a landing suite (pure): `"top level"` at depth 0, else `"inside <title>"` where
 * `<title>` is the title of the enclosing header row (the row whose line start equals the suite id). A terse
 * fallback is used when that header is not in `headers` (defensive — the suite id always names a real row).
 */
export function scopeLabel(
  landingDepth: number,
  landingSuiteId: string,
  headers: readonly { lineStart: number; title: string }[],
): string {
  if (landingDepth === 0) {
    return "top level";
  }
  const id = Number(landingSuiteId);
  const header = headers.find((h) => h.lineStart === id);
  return header ? `inside ${header.title}` : "inside this block";
}

/** Which row the insertion bar aligns to, and which edge of its rect (the DOM layer reads the rect). */
export interface BarAnchor {
  /** The row (by its line start) whose rect edge the insertion bar sits on. */
  anchorLineStart: number;
  /** Which edge of that row's rect: the bar's `top` follows the row's `top` or `bottom`. */
  edge: "top" | "bottom";
}

/**
 * Resolve which row edge the insertion bar should sit on for a drop (pure; the DOM layer maps the returned
 * row → `getBoundingClientRect()` and uses `edge`). For a normal anchor the bar hugs the anchor row (its
 * BOTTOM for an `after`, its TOP for a `before`).
 *
 * The one case that needs correction is the control-HEADER "after the whole block" gesture (the bottom
 * third of a for/if header, {@link resolveDrop}): there the anchor is the HEADER with `after`, but the
 * engine lands the block AFTER the ENTIRE block (its `end_lineno`), which is visually BELOW every body row.
 * Anchoring the bar to the header's bottom would draw it directly above the body — indistinguishable from
 * the middle-third "into the body" bar — so it must sit at the block's VISUAL bottom instead. We find that
 * last body row by walking `rows` (document order) forward from the header while each row is either DEEPER
 * (a body row) or an `elif`/`else` CONTINUATION at the header's own nesting (whose own body then follows,
 * deeper) — matching the engine's block extent (`dest.end_lineno`). `rows` must be in document order.
 */
export function insertionBarAnchor(res: DropResolution, rows: readonly RowDropContext[]): BarAnchor {
  const anchor = rows.find((r) => r.lineStart === res.anchorLineStart);
  if (anchor && anchor.isControlHeader && res.toPosition === "after") {
    const start = rows.indexOf(anchor);
    let lastBody = anchor;
    for (let i = start + 1; i < rows.length; i++) {
      const r = rows[i];
      const deeper = r.nesting > anchor.nesting;
      const continuation =
        r.nesting === anchor.nesting && (r.control === "elif" || r.control === "else");
      if (deeper || continuation) {
        lastBody = r;
      } else {
        break; // a genuine following sibling at the header's nesting — the block ends above it
      }
    }
    return { anchorLineStart: lastBody.lineStart, edge: "bottom" };
  }
  return {
    anchorLineStart: res.anchorLineStart,
    edge: res.toPosition === "after" ? "bottom" : "top",
  };
}

// ---- keyboard walk: ↑/↓ as a stepwise cross-suite drag (#222 cross-suite / "walk into blocks") -------
//
// The ↑/↓ arrows are the KEYBOARD equivalent of the drag: a press moves the step one insertion slot in
// visible (DFS) order, ENTERING a following loop/if body when it reaches one and stepping out the far
// side — so repeated ↓ walks the step through every position top-to-bottom. It reuses the SAME slots
// drag-and-drop reaches ({@link resolveDrop}: a leaf's before/after, a control header's before-outer /
// into-body-first / after-whole-block), so an arrow move maps 1:1 to a drag-to-target `move_row`
// ({@link buildMoveToRequest}) and rides the verified cross-suite engine path — no new engine surface.

/**
 * Every insertion slot of a handler, in visible (DFS) order — the ordered targets the ↑/↓ walk steps
 * through (pure). Each slot is a {@link DropResolution} identical to what {@link resolveDrop} yields for
 * the equivalent drag. `rows` MUST be in document order and MUST already have the moving block removed
 * (so no slot lands inside it). A suite contributes one "before its first child" slot, then one slot
 * after each primary child; a control header recurses into its body (the "into body" slots) and, after
 * its elif/else continuation bodies, gets an "after the whole block" slot at the outer level; a
 * send/return contributes no "after" slot (a block never lands after the return). elif/else headers are
 * CONTINUATIONS (consumed with their `if`), never standalone slots.
 *
 * Exported (BACKLOG #1758) so a parity suite can compare it against the CSP-isolated copy of
 * `buildDropSlots` in `media/stepsWebview.js`; it has no production caller outside {@link walkMove}.
 */
export function buildDropSlots(rows: readonly RowDropContext[]): DropResolution[] {
  const childrenBySuite = new Map<string, RowDropContext[]>();
  for (const r of rows) {
    const list = childrenBySuite.get(r.suite);
    if (list) {
      list.push(r);
    } else {
      childrenBySuite.set(r.suite, [r]);
    }
  }
  // Every function's top-level suite, in document order. A module's Steps page holds one section per
  // Handler or Router, and seeding from the first alone left every later function with no slots, so
  // its arrows read as already at the end (BACKLOG #5840). {@link walkMove} scopes rows to one function.
  const rootSuites = [...new Set(rows.filter((r) => r.nesting === 0).map((r) => r.suite))];
  const slots: DropResolution[] = [];
  const isContinuation = (r: RowDropContext): boolean =>
    r.control === "elif" || r.control === "else";
  const emitSuite = (suiteId: string): void => {
    const children = childrenBySuite.get(suiteId) ?? [];
    let firstEmitted = false;
    for (let i = 0; i < children.length; i++) {
      const R = children[i];
      if (isContinuation(R)) {
        continue; // handled when we reach its `if`; never a standalone slot
      }
      if (!firstEmitted) {
        // The gap before the suite's first primary child (also the "into body, first statement" slot).
        slots.push({
          anchorLineStart: R.lineStart,
          anchorLineEnd: R.lineEnd,
          toPosition: "before",
          toSuite: suiteId,
          landingDepth: R.nesting,
        });
        firstEmitted = true;
      }
      if (R.isControlHeader) {
        emitSuite(String(R.lineStart)); // the block's own body — the "into body" slots
        for (let j = i + 1; j < children.length && isContinuation(children[j]); j++) {
          emitSuite(String(children[j].lineStart)); // each elif/else continuation body
        }
        // The gap AFTER the whole if/elif/else (or for) block, back at the outer level.
        slots.push({
          anchorLineStart: R.lineStart,
          anchorLineEnd: R.lineEnd,
          toPosition: "after",
          toSuite: suiteId,
          landingDepth: R.nesting,
        });
      } else if (!isReturnRow(R)) {
        // A mid-body append send (ADR 0104) emits an after-slot like any leaf; a terminal return /
        // scaffold footer does not (a block never lands after the return).
        slots.push({
          anchorLineStart: R.lineStart,
          anchorLineEnd: R.lineEnd,
          toPosition: "after",
          toSuite: suiteId,
          landingDepth: R.nesting,
        });
      }
    }
  };
  for (const suiteId of rootSuites) {
    emitSuite(suiteId);
  }
  return slots;
}

// ---- Steps block copy / cut / paste: extent + capture + clipboard (ADR 0076 §5, block clipboard) ----
//
// COPY/CUT capture a movable block's SOURCE TEXT into a WEBVIEW-OWNED clipboard (`vscode.setState`, NOT the
// OS clipboard — it survives re-projection). PASTE re-inserts it at an anchor, re-indented to the anchor's
// suite by the ENGINE (`paste_block`, reusing the cross-suite move re-indent). These pure helpers are the
// source of truth the inline stepsView.ts <script> mirrors (it can't import across the webview boundary).

/** The captured Steps block on the webview clipboard (stored via `vscode.setState`, survives re-projection).
 * `source` is the block LF-joined (no trailing EOL); the engine derives the paste indent from it, never from
 * `nesting`. `nesting`/`kind`/`lineCount`/`label` are UX-only (the toolbar/toast). */
export interface ClipboardBlock {
  source: string;
  nesting: number;
  kind: RowKind;
  lineCount: number;
  label: string;
}

/** A row the capture sees — a {@link RowDropContext} plus its projection-time source (`expectSrc`), which
 * the capture joins into the clipboard block. (RowDropContext already carries the coords/suite/kind/control.) */
export type BlockCaptureRow = RowDropContext & { expectSrc: string };

/**
 * The [startIndex, endIndex] row span of the movable block whose header is at `blockStartLine`, in `rows`
 * (document order) — a LEAF is itself; an `if`/`for` control HEADER extends over its DEEPER body rows and
 * its `elif`/`else` CONTINUATIONS' bodies (the same extent {@link walkMove} moves and {@link captureBlock}
 * joins). Returns null when the start row is absent or not draggable, so a code/elif/else/missing start is a
 * non-extent. Pure — {@link walkMove} and {@link captureBlock} both route through it so they cannot diverge.
 */
export function blockExtent(
  rows: readonly RowDropContext[],
  blockStartLine: number,
): { startIndex: number; endIndex: number } | null {
  const mi = rows.findIndex((r) => r.lineStart === blockStartLine);
  if (mi < 0) {
    return null;
  }
  const moving = rows[mi];
  if (!moving.draggable) {
    return null;
  }
  let mj = mi;
  if (moving.isControlHeader) {
    for (let i = mi + 1; i < rows.length; i++) {
      const r = rows[i];
      const deeper = r.nesting > moving.nesting;
      const continuation =
        r.nesting === moving.nesting && (r.control === "elif" || r.control === "else");
      if (deeper || continuation) {
        mj = i;
      } else {
        break;
      }
    }
  }
  return { startIndex: mi, endIndex: mj };
}

/**
 * Capture the movable block whose header is at `blockStartLine` into its clipboard-ready shape (pure). The
 * block SOURCE is `rows[mi..mj].expectSrc` joined by "\n" — which equals the verbatim buffer slice in the
 * engine LF model (the coverage/contiguity invariant makes each row's projected source contiguous). Returns
 * null unless the start row is MOVABLE (draggable + not a `code` row) — the same scope reorder allows; a
 * `code`/`elif`/`else`/absent start yields null (a friendly no-op at the call site).
 */
export function captureBlock(
  rows: readonly BlockCaptureRow[],
  blockStartLine: number,
): {
  source: string;
  nesting: number;
  kind: RowKind;
  lineStart: number;
  lineEnd: number;
  lineCount: number;
} | null {
  const extent = blockExtent(rows, blockStartLine);
  if (!extent) {
    return null;
  }
  const start = rows[extent.startIndex];
  if (start.kind === "code") {
    return null; // a Code step is read-only — never copied (blockExtent marks it draggable to intercept)
  }
  const source = rows
    .slice(extent.startIndex, extent.endIndex + 1)
    .map((r) => r.expectSrc)
    .join("\n");
  return {
    source,
    nesting: start.nesting,
    kind: start.kind,
    lineStart: start.lineStart,
    lineEnd: rows[extent.endIndex].lineEnd,
    lineCount: extent.endIndex - extent.startIndex + 1,
  };
}

/** A short, human label for a captured block (UX-only — the toolbar tooltip + the copy/cut/paste toast).
 * `control` (the row's `if`/`for` keyword) distinguishes "the loop" from "the if block"; a leaf run uses its
 * step count. */
export function blockLabel(
  kind: RowKind,
  lineCount: number,
  control?: "if" | "elif" | "else" | "for",
): string {
  if (kind === "control") {
    return control === "for" ? "the loop" : `the ${control ?? "if"} block`;
  }
  return lineCount > 1 ? `${lineCount} steps` : "1 step";
}

/**
 * Resolve where a ↑/↓ arrow press on the block starting at `blockStartLine` should land (pure; the
 * source of truth the inline stepsView.ts <script> mirrors, like {@link resolveDrop}). The block's whole
 * span is removed, every insertion slot is enumerated in visible order ({@link buildDropSlots}), the
 * block's CURRENT gap is located, and the ADJACENT slot in `direction` is returned as a
 * {@link DropResolution} — which maps 1:1 to a drag-to-target `move_row` ({@link buildMoveToRequest}),
 * reusing the verified cross-suite engine path. Returns null when there is no next slot (the block is
 * already at the very top/bottom of the handler) or when it is the SOLE primary child of its suite
 * (moving it would empty the suite — the engine refuses that, so the arrow is a no-op). `allRows` is in
 * document order and may hold several functions' rows (the webview passes the whole page): only the
 * moving row's own function is walked, so a step never walks into another one (BACKLOG #5830/#5840).
 * A function is told apart by its top-level suite id (its def line), never by name: a module may hold a
 * `@router` and a `@handler` registered under the same name.
 */
export function walkMove(
  allRows: readonly RowDropContext[],
  blockStartLine: number,
  direction: "up" | "down",
): DropResolution | null {
  const at = allRows.findIndex((r) => r.lineStart === blockStartLine);
  if (at < 0) {
    return null;
  }
  // Each function's rows are contiguous and open with a nesting-0 row, so a row belongs to the root
  // suite of the last nesting-0 row at or above it.
  let root = "";
  const roots = allRows.map((r) => (r.nesting === 0 ? (root = r.suite) : root));
  const rows = allRows.filter((_r, i) => roots[i] === roots[at]);
  // The block's row span [mi..mj] — the SAME extent {@link captureBlock} joins, so an arrow move and a
  // copy/cut can never disagree about what "the block" is (both go through {@link blockExtent}).
  const extent = blockExtent(rows, blockStartLine);
  if (!extent) {
    return null;
  }
  const { startIndex: mi, endIndex: mj } = extent;
  const moving = rows[mi];
  if (!moving.suite) {
    return null;
  }
  // The block's true siblings = the PRIMARY children of its suite (elif/else are continuations). Moving
  // the sole primary child would empty the suite — the engine refuses it (constraint 4), so grey it.
  const siblings = rows.filter(
    (r) => r.suite === moving.suite && !(r.control === "elif" || r.control === "else"),
  );
  if (siblings.length < 2) {
    return null;
  }
  const k = siblings.findIndex((r) => r.lineStart === moving.lineStart);
  const slots = buildDropSlots(rows.filter((_r, idx) => idx < mi || idx > mj));
  // The block's CURRENT gap: "after the previous sibling", or (it was first) "before the next sibling".
  const current =
    k > 0
      ? { toSuite: moving.suite, toPosition: "after" as const, anchorLineStart: siblings[k - 1].lineStart }
      : { toSuite: moving.suite, toPosition: "before" as const, anchorLineStart: siblings[1].lineStart };
  const ci = slots.findIndex(
    (s) =>
      s.toSuite === current.toSuite &&
      s.toPosition === current.toPosition &&
      s.anchorLineStart === current.anchorLineStart,
  );
  if (ci < 0) {
    return null; // defensive — the current gap is always one of the enumerated slots
  }
  return (direction === "down" ? slots[ci + 1] : slots[ci - 1]) ?? null;
}

/**
 * Build an insert_row spec: a NEW vocabulary `action` (+ its scalar `params`) inserted relative to an
 * anchor recognized row (pure; unit-testable). The anchor's projection-time source is carried as
 * `expect_src` so the insertion is refused on a stale coordinate (F7).
 */
export function buildInsertRequest(
  anchor: { handler: string; lineStart: number; lineEnd: number; expectSrc?: string },
  action: string,
  params: Record<string, string>,
  position: "before" | "after" = "after",
): InsertRequest {
  const req: InsertRequest = {
    handler: anchor.handler,
    line_start: anchor.lineStart,
    line_end: anchor.lineEnd,
    op: "insert_row",
    position,
    action,
    params,
  };
  if (anchor.expectSrc !== undefined) {
    req.expect_src = anchor.expectSrc;
  }
  return req;
}

/**
 * Build a paste_block spec: insert the clipboard `clip.source` at the SELECTED anchor, re-indented to the
 * anchor's suite by the engine (pure; unit-testable). The POSITION follows the toolbar-Add rule: a
 * terminal return or scaffold footer ({@link isReturnRow}) takes the paste BEFORE it, and every other
 * anchor, a mid-body append send included, takes it `after`. An explicit `"before"` wins: the page sends
 * it when {@link resolveInsertAnchor} moved a paste on a control header to "before the block's first
 * body row" (BACKLOG #5839). There is no explicit `"after"`, so no caller can put a paste after a return.
 * The anchor's projection-time source rides as `expect_src` (the F7 stale guard); only `clip.source` is
 * used from the clipboard (the engine derives the indent from the block text, never from `clip.nesting`).
 */
export function buildPasteRequest(
  anchor: {
    handler: string;
    lineStart: number;
    lineEnd: number;
    expectSrc?: string;
    kind: RowKind;
    appended?: boolean;
    scaffold?: string;
  },
  clip: ClipboardBlock,
  explicit?: "before",
): PasteRequest {
  // A terminal return / scaffold footer takes the block BEFORE it (no dead code); a mid-body append send
  // (ADR 0104) takes it after.
  const position: "before" | "after" = explicit ?? (isReturnRow(anchor) ? "before" : "after");
  const req: PasteRequest = {
    handler: anchor.handler,
    line_start: anchor.lineStart,
    line_end: anchor.lineEnd,
    op: "paste_block",
    position,
    block: clip.source,
  };
  if (anchor.expectSrc !== undefined) {
    req.expect_src = anchor.expectSrc;
  }
  return req;
}

/**
 * One-editor-at-a-time + webview↔document update-loop guard (ADR 0076 §5, the InterSystems guardrail).
 *
 * `beginEdit()` claims the single in-flight slot (returns false if an edit is already applying, so a
 * second field change never races a half-applied rewrite). Instead of silently dropping that second
 * change, the caller `queue()`s it — coalesced by field — and drains it via `takePending()` once the
 * in-flight rewrite finishes, so the user's typed intent is never lost (F5). While an edit is applying,
 * `shouldReactToDocumentChange()` is false, so the `WorkspaceEdit` we apply does NOT feed back into a
 * re-render that would fight the webview (the loop). `endEdit()` releases the slot. Pure + synchronous,
 * so the provider's flow is unit-testable without the Extension Host.
 *
 * A suppressed change is DEFERRED, not dropped (BACKLOG #1759). `shouldReactToDocumentChange()` returning
 * false is the right answer for OUR OWN `WorkspaceEdit`, but the provider cannot tell that apart from a
 * USER save that happened to land while a `lens rewrite` held the slot — and returning false made the
 * caller return early, discarding the save outright. The view would then keep showing a projection of
 * the pre-save buffer until the next save. So a caller that declines to react calls
 * {@link EditLoopGuard.noteSuppressedChange}, and the release path ({@link releaseEdit}) runs the owed
 * refresh once the slot frees. The debt is recorded as a single boolean (a re-projection is idempotent —
 * ten suppressed saves owe exactly one refresh), mirroring the queue/take shape of the pending edits.
 */
export class EditLoopGuard {
  private inFlight = false;
  private suppressedChange = false;
  private readonly pending = new Map<string, EditMessage>();

  beginEdit(): boolean {
    if (this.inFlight) {
      return false;
    }
    this.inFlight = true;
    return true;
  }

  /**
   * Remember an edit that arrived while one was applying, so it is applied after the in-flight rewrite
   * rather than silently dropped (F5). Coalesced by field (handler + line range + param name): re-typing
   * the SAME field keeps only the latest value; distinct fields each retain their own pending edit.
   */
  queue(msg: EditMessage): void {
    const key = `${msg.handler} ${msg.lineStart} ${msg.lineEnd} ${msg.name}`;
    this.pending.set(key, msg);
  }

  /** Take the next queued edit to apply (FIFO by first-seen field), or `undefined`. Keeps the slot claimed. */
  takePending(): EditMessage | undefined {
    const next = this.pending.entries().next();
    if (next.done) {
      return undefined;
    }
    const [key, msg] = next.value;
    this.pending.delete(key);
    return msg;
  }

  /**
   * Discard every queued param edit WITHOUT applying it (the orphaned-queue hazard, ADR 0076 §5 v2). A
   * STRUCTURAL op (insert/delete/move) shifts every row coordinate and forces a full re-projection, so a
   * param edit that was queued while the structural op held the slot references now-invalid PRE-op
   * coordinates. Draining it later would edit the wrong (shifted) row — or, if a textually-identical row
   * slid into the stale line range, silently pass the F7 guard and edit the wrong instance. The
   * structural path calls this before releasing the slot so those stale edits never survive re-projection.
   */
  clearPending(): void {
    this.pending.clear();
  }

  endEdit(): void {
    this.inFlight = false;
  }

  /**
   * Record that a document change arrived while the slot was held and was therefore NOT acted on, so the
   * re-projection it owes can run when the slot frees (BACKLOG #1759). Idempotent: a re-projection reads
   * the whole buffer, so any number of suppressed changes owe exactly one refresh. Prefer
   * {@link releaseEdit} over calling {@link EditLoopGuard.endEdit} directly so the debt is always paid.
   */
  noteSuppressedChange(): void {
    this.suppressedChange = true;
  }

  /** Take (and CLEAR) the owed-refresh flag — the same clear-on-read contract {@link takePending} has,
   * so a refresh can never be run twice for one suppressed change. */
  takeSuppressedChange(): boolean {
    const owed = this.suppressedChange;
    this.suppressedChange = false;
    return owed;
  }

  get isEditing(): boolean {
    return this.inFlight;
  }

  /** Whether a document change was suppressed and still owes a re-projection (diagnostics/tests). */
  get hasSuppressedChange(): boolean {
    return this.suppressedChange;
  }

  /** How many distinct-field edits are waiting to be applied after the in-flight one (F5). */
  get pendingCount(): number {
    return this.pending.size;
  }

  /** Whether a document-change event should trigger a re-render (false for our own in-flight edit). */
  shouldReactToDocumentChange(): boolean {
    return !this.inFlight;
  }
}

/**
 * Release the single edit slot, then run any re-projection a document change owed while the slot was
 * held (BACKLOG #1759). THE ONLY sanctioned way to release: calling {@link EditLoopGuard.endEdit}
 * directly frees the slot without paying the debt, which is exactly the dropped-save defect — a save
 * that landed mid-rewrite would leave the view showing a stale projection until the user saved again.
 *
 * `onRefreshOwed` is invoked at most once per suppressed run (the flag is clear-on-read) and NOT AT ALL
 * when nothing was suppressed, so the ordinary path is unchanged. Synchronous and never throwing on its
 * own; the callback is the caller's (the provider schedules its debounced `render()`).
 */
export function releaseEdit(guard: EditLoopGuard, onRefreshOwed?: () => void): void {
  guard.endEdit();
  if (guard.takeSuppressedChange()) {
    onRefreshOwed?.();
  }
}

/**
 * The ONE debounced re-projection channel (ADR 0076 §5 "sync on save", Amendment C / BACKLOG #1759).
 *
 * Two callers ask for a re-projection and they must not stack: the save subscription, and
 * {@link releaseEdit} paying the refresh a suppressed save owed. Both go through {@link schedule}, so
 * they coalesce into one run exactly like two rapid saves do.
 *
 * {@link cancel} is the half that stops a suppressed save from producing TWO re-projections. Three of
 * the provider's release sites (`applyStructural`, `applyPickedEdit`, `applyUndoRedo`) release the slot
 * and then FORCE a full re-projection a few lines later. Without cancellation the forced run and the
 * armed debounced run both fire — a second `lens parse` child process and a second whole-webview HTML
 * replacement ~250 ms later, which lands on the user as a flicker that eats focus and any half-typed
 * input. A re-projection reads the whole current buffer, so the run starting NOW already satisfies
 * whatever the armed one owed: cancelling is a discharge, not a drop.
 *
 * `cancel` covers the release-THEN-force order only. The provider's `render()` therefore ALSO calls
 * {@link EditLoopGuard.takeSuppressedChange} for the force-THEN-release order (`drainEdits`' rejection
 * handler renders INSIDE the drain, before the `finally` releases, so nothing is armed yet to cancel).
 * Paths that return before ANY render — a `lens rewrite` refusal, a disposed panel — reach neither
 * discharge, so the deferral stays load-bearing exactly where it is the only route.
 *
 * Timer functions are injected rather than closed over so the whole channel is unit-testable node-side
 * with a fake clock, the same reason {@link drainEdits} lives here instead of in the provider.
 */
export class RerenderDebouncer<H = unknown> {
  private handle: H | undefined;

  constructor(
    private readonly run: () => void,
    private readonly delayMs: number,
    private readonly setTimer: (fn: () => void, ms: number) => H,
    private readonly clearTimer: (handle: H) => void,
  ) {}

  /** Arm (or RE-arm) the debounce. Repeated calls before it fires collapse to one run. */
  schedule(): void {
    this.cancel();
    this.handle = this.setTimer(() => {
      this.handle = undefined;
      this.run();
    }, this.delayMs);
  }

  /** Discharge any armed run. Called at the TOP of a re-projection, and on panel dispose. */
  cancel(): void {
    if (this.handle !== undefined) {
      this.clearTimer(this.handle);
      this.handle = undefined;
    }
  }

  /** Whether a run is currently armed (tests + diagnostics). */
  get armed(): boolean {
    return this.handle !== undefined;
  }
}

/**
 * Which path an edit came through, for the rebaser (BACKLOG #5943). A typed edit's value is already on
 * the page that posted it, in the field the user typed into. A field pick's value is not on any page
 * until the next projection, because the page shows no optimistic value for a pick.
 */
export type EditKind = "typed" | "pick";

/**
 * What a drain is given to carry an edit's `expectSrc` over the writes since its page was projected
 * (BACKLOG #5943). `onAck` posts a {@link RowSourceAck} to the page; a throw from it, from `readSource`
 * or from the rebaser is logged and latches the rebase off.
 */
export interface EditRebase {
  rebaser: QueuedEditRebaser;
  readSource: () => string;
  log?: (text: string) => void;
  onAck?: (ack: RowSourceAck) => void;
}

/**
 * A drain's `apply`. When the drain is given a rebase, it passes `pend`, and `apply` calls it with the
 * write it is about to make, after the write is computed and before the document changes; the drain
 * then records the edit, which settles that write ({@link QueuedEditRebaser.pend}). Returns what it
 * wrote only when the write landed.
 */
export type ApplyEdit = (msg: EditMessage, pend?: (write: AppliedRewrite) => void) => Promise<AppliedRewrite | void>;

/**
 * Drain one edit + any queued follow-ups through `apply`, one at a time, under the loop guard (ADR 0076
 * §5). Extracted from the provider (which imports vscode) so the whole drain — including the guarantee
 * that an UNEXPECTED `apply` rejection never strands a queued edit — is unit-testable node-side.
 *
 * If an edit is already in flight, `first` is queued (coalesced by field) and this returns — the running
 * drain will pick it up. Otherwise it claims the slot and drains `first` then everything `takePending()`
 * yields. `apply` performs the actual `lens rewrite` + `WorkspaceEdit`; its OWN handled outcomes (a CLI
 * refusal) never throw, but an unexpected `WorkspaceEdit` rejection (or a spawn failure) would — that is
 * caught, routed to `onError`, and the loop KEEPS DRAINING so a pending second edit is not wedged until
 * the user types again. The slot is always released in `finally` — through {@link releaseEdit}, so a
 * document change suppressed during the drain still gets its re-projection (BACKLOG #1759), including on
 * the rejected-apply path above. Never throws.
 */
export async function drainEdits(
  guard: EditLoopGuard,
  first: EditMessage,
  apply: ApplyEdit,
  onError?: (err: unknown, msg: EditMessage) => void,
  onRefreshOwed?: () => void,
  rebase?: EditRebase,
): Promise<void> {
  // A typed edit reaches here as the provider receives it, so this is its arrival (BACKLOG #5943).
  const arrived = rebase !== undefined && first.arrival === undefined ? { ...first, arrival: rebase.rebaser.arrive() } : first;
  if (!guard.beginEdit()) {
    guard.queue(arrived);
    return;
  }
  await drainHeldEdits(guard, arrived, "typed", apply, onError, onRefreshOwed, rebase);
}

/**
 * {@link drainEdits} for a caller that has already claimed the slot with `guard.beginEdit()`: the field
 * picker, which declines a pick while an edit is in flight rather than queueing it. `firstKind` is the
 * path `first` came through; every edit taken from the queue is typed. Releases the slot, never throws.
 */
export async function drainHeldEdits(
  guard: EditLoopGuard,
  first: EditMessage,
  firstKind: EditKind,
  apply: ApplyEdit,
  onError?: (err: unknown, msg: EditMessage) => void,
  onRefreshOwed?: () => void,
  rebase?: EditRebase,
): Promise<void> {
  // An edit's expectSrc is carried over the rewrites already applied to its row only when `rebase` is
  // given, since the rebase must compare the live buffer (BACKLOG #5943). A throw while reading the
  // buffer, recording a write or posting its acknowledgement is logged, latches the rebase off, and the
  // edit goes as posted, so the drain still never throws; the engine's stale guard then decides, as it
  // does with no rebase.
  const failed = (stage: string, err: unknown): void => {
    rebase?.rebaser.latch();
    try {
      rebase?.log?.(`Steps edit rebase ${stage} failed: ${errorText(err)}`);
    } catch {
      // A throwing logger must not escape the drain; the rebase is already latched off, which is all a
      // failure needs.
    }
  };
  const carry = (msg: EditMessage): EditMessage => {
    if (rebase === undefined) {
      return msg;
    }
    try {
      return rebase.rebaser.rebase(msg, rebase.readSource);
    } catch (err) {
      failed("read", err);
      return msg;
    }
  };
  // The edit's page is kept from here until record(), across the rewrite apply awaits (BACKLOG #5943).
  const begin = (msg: EditMessage): void => {
    try {
      rebase?.rebaser.begin(msg.projection);
    } catch (err) {
      failed("begin", err);
    }
  };
  // Given to `apply` only with a rebase, because only this drain's record() settles what it registers.
  const pendFor = (msg: EditMessage): ((write: AppliedRewrite) => void) | undefined =>
    rebase === undefined
      ? undefined
      : (write) => {
          try {
            rebase.rebaser.pend(write, msg.projection);
          } catch (err) {
            failed("pend", err);
          }
        };
  const record = (msg: EditMessage, kind: EditKind, wrote: AppliedRewrite | void): void => {
    if (rebase === undefined) {
      return;
    }
    let ack: RowSourceAck | undefined;
    try {
      ack = rebase.rebaser.record(msg, wrote, kind);
    } catch (err) {
      failed("record", err);
      return;
    }
    if (ack !== undefined && rebase.onAck !== undefined) {
      try {
        rebase.onAck(ack);
      } catch (err) {
        failed("acknowledgement", err);
      }
    }
  };
  try {
    let kind = firstKind;
    let current: EditMessage | undefined = carry(first);
    while (current) {
      let wrote: AppliedRewrite | void = undefined;
      try {
        begin(current);
        wrote = await apply(current, pendFor(current));
      } catch (err) {
        rebase?.rebaser.latch(); // the buffer's state is unknown after an unexpected rejection
        try {
          onError?.(err, current);
        } catch {
          // A throwing handler must not strand the queued edits; the rejection was already caught here.
        }
      }
      record(current, kind, wrote);
      const next = guard.takePending();
      kind = "typed";
      current = next === undefined ? undefined : carry(next);
    }
  } finally {
    releaseEdit(guard, onRefreshOwed);
  }
}

/**
 * A thrown value as text for a toast or a log line. Never throws: `String()` of an object with no
 * prototype throws, so that case, and any other conversion failure, gets a fixed fallback.
 */
export function errorText(err: unknown): string {
  try {
    return err instanceof Error ? err.message : String(err);
  } catch {
    return "an unexpected error";
  }
}

/**
 * What one applied param edit wrote (BACKLOG #5943): the buffer sent to `lens rewrite` and the source
 * written back. `apply` returns it only when the write landed; a refusal, a no-op or a disposed panel
 * returns nothing.
 */
export interface AppliedRewrite {
  before: string;
  after: string;
}

/**
 * The applied row's text after `write`, or `undefined` when the write did more than rewrite that row in
 * place: a different line count, any changed line outside the row, or a row that did not read
 * `msg.expectSrc` before the write. Only an in-place rewrite of one row leaves every other row's
 * coordinates and source as they were.
 */
export function rowAfterRewrite(msg: EditMessage, write: AppliedRewrite): string | undefined {
  if (msg.expectSrc === undefined) {
    return undefined;
  }
  const before = physicalLines(write.before);
  const after = physicalLines(write.after);
  const lo = msg.lineStart - 1;
  const hi = msg.lineEnd;
  if (before.length !== after.length || lo < 0 || hi <= lo || hi > before.length) {
    return undefined;
  }
  if (before.slice(lo, hi).join("\n") !== msg.expectSrc) {
    return undefined;
  }
  for (let i = 0; i < before.length; i++) {
    if ((i < lo || i >= hi) && before[i] !== after[i]) {
      return undefined;
    }
  }
  return after.slice(lo, hi).join("\n");
}
/**
 * The host's acknowledgement to the Steps page that a row's source changed under a value the page
 * already shows (BACKLOG #5943). The page replaces `data-expect-src` on that row's elements, only where
 * it still reads `from`, and stamps them with `version`; its later edits on the row echo the version as
 * {@link EditMessage.rowVer}. Sent only for a typed write, because only a typed value is already on the
 * page. The page discards one for another projection.
 */
export interface RowSourceAck {
  command: "rowSource";
  projection: number;
  handler: string;
  lineStart: number;
  lineEnd: number;
  /** The row's source as the page holds it now. */
  from: string;
  /** The row's source after the write. */
  to: string;
  /** The chain position of the write; the page echoes it as `rowVer`. */
  version: number;
}

/** A recorded write. The i-th write produced the chain's buffer `startSeq + i + 1`. */
interface ChainWrite {
  readonly after: string;
  readonly arrival: number | undefined;
  readonly lineStart: number;
  readonly lineEnd: number;
  readonly name: string;
  readonly kind: EditKind;
  readonly projection: number;
}

/**
 * A write registered with {@link QueuedEditRebaser.pend} before it is applied to the document, so a
 * render that reads its output before {@link QueuedEditRebaser.record} runs can name it, with the
 * projection of the page that posted it. It is pending while it is the rebaser's `pending`; once
 * settled, `seq` is the chain position it was recorded at, or stays `undefined` when it was discarded.
 */
interface PendingWrite {
  readonly before: string;
  readonly after: string;
  readonly projection: number | undefined;
  seq: number | undefined;
}

/**
 * A projection an edit may still be rebased from: its buffer, and that buffer's chain position. A
 * projection whose render read a pending write's output has no base until that write is settled, and
 * `awaiting` names the write until then.
 */
interface KeptProjection {
  readonly source: string;
  base: number | undefined;
  awaiting: Readonly<PendingWrite> | undefined;
}

/**
 * What a render read ({@link QueuedEditRebaser.mark}): the chain's end position when the buffer read was
 * exactly the chain's end, or the pending write when it was that write's output. A `seq` mark with no
 * position means the buffer has none. Positions are never reused, so a mark from an earlier chain
 * names no buffer.
 */
export type ChainMark =
  | { readonly kind: "seq"; readonly seq: number | undefined }
  | { readonly kind: "pending"; readonly write: Readonly<PendingWrite> };

/**
 * Carries an edit's `expectSrc` forward over the param writes applied since the page it was made on
 * was projected (BACKLOG #5943). The page's rows keep the source they were projected with until the
 * next projection, so an edit on a row rewritten since, queued behind that rewrite or posted before the
 * re-projection arrives, carries the row's old text, and the engine's stale guard (F7) refuses it.
 *
 * The rebaser keeps one CHAIN: a start buffer and the writes recorded since, each an in-place rewrite of
 * one row ({@link rowAfterRewrite}) that read the previous write's output. Every buffer in the chain
 * has a position, so every row outside the rewritten ones has the same lines at the same numbers in
 * each. A write that is not in place, has no known projection, or read a buffer other than the chain's
 * end ends the chain ({@link latch}), unless it read exactly its own projection's buffer, which starts
 * a new chain there. So does an unexpected rejection or a throw.
 *
 * Every projection gets an id, which the page echoes in each edit ({@link EditMessage.projection}), and
 * a BASE: the chain position of the buffer it was projected from. The provider registers each write
 * with {@link pend} before it applies it to the document, and takes a {@link mark} when render reads the
 * buffer, before the parse is awaited. So a render that finishes after a write has landed still names
 * the buffer the page shows by position: the chain's end at the read, or the pending write whose output
 * it read, which takes the position {@link record} gives that write, or none when the write is
 * discarded. A render of any other buffer is placed at the chain's end when it is exactly the end
 * buffer, at the chain's start when it is exactly the buffer {@link record} last started a new chain at
 * and the chain still starts there, and otherwise starts a new chain at it. Buffer text picks no
 * other position in the chain.
 * The rebaser keeps the newest projection, the one before it unless the newest started a new chain,
 * and the projection of the edit the drain is applying ({@link begin}), so {@link record} can place
 * its write. It drops every write before the oldest of their bases. An edit from any other
 * projection is sent as posted, and so is one from a projection with no base, except as the last
 * paragraph below says.
 *
 * What the page shows is decided by evidence, not inferred from buffers. A page shows its own base, and
 * the value of each param it typed itself, in the field it typed into. It does not show a pick until it
 * is projected again, nor a write another page posted. After each typed write from the newest page, the
 * rebaser acknowledges the row's new source to that page ({@link RowSourceAck}) when every write on the
 * row since the page's last acknowledged version came from the page's own typing. The page's edits echo
 * the version it applied as {@link EditMessage.rowVer}, and the rebaser accepts only a version it sent
 * to that page for that row, including one a later restart of the chain has dropped.
 *
 * An edit's `expectSrc` is replaced with the live row's text only when all of these hold, and with the
 * row its page was projected with only as the last paragraph says; otherwise it is sent as posted, and
 * the engine's stale guard decides exactly as it does with no rebaser:
 *
 *  - its projection is kept and has a base, and its `rowVer`, when it has one, was acknowledged to it;
 *  - its `expectSrc` is the row's text in the buffer at that base, or at its `rowVer` while the chain
 *    still holds that version;
 *  - every write since on a row overlapping the edit's row is on that same row, and each one that wrote
 *    the edit's own param is a typed write from the edit's own page. A write of another param of the
 *    row is carried over: the edit sets its own param only. A same-param write is carried over only
 *    when it arrived before the edit ({@link EditMessage.arrival}): the page posts in order, so it
 *    was on the page when the edit was made. That holds for a pick too, whose request arrives before
 *    its picker opens, so a value typed while the picker is open is never written over;
 *  - the live buffer, read just before the edit is sent, is exactly the chain's end. A change made
 *    between recorded writes (an undo, a structural op, another panel, split-view typing) leaves the
 *    edit unrebased, except as the last paragraph says. Split-view typing made while a rewrite is in flight is not covered: applyOne
 *    overwrites it with the rewrite's output, as it always has, and the write is recorded as clean.
 *
 * An edit stamped with a version acknowledged to its page, with the row it gave the page, from a kept
 * projection, that is not carried from that version is tried from the projection's base with the row
 * the page was projected with, which is the row main sends, under the same conditions. It is sent as
 * posted when the page does not show a write since that base. When it is still not carried, it is sent
 * with that projected row, as main sends it, when the live row reads that row and the live buffer is
 * exactly the page's projected buffer or, while the page has a base, a buffer the chain holds, as after
 * an undo of the acknowledged write; otherwise it is sent as posted.
 */
export class QueuedEditRebaser {
  // Every chain position ever issued, so a version is never reused across chains.
  private seqCounter = 0;
  private start: string | undefined;
  private startSeq = 0;
  private writes: ChainWrite[] = [];
  private projections = new Map<number, KeptProjection>();
  private arrivals = 0;
  private latest: number | undefined;
  // The write being applied to the document, registered before it is applied (pend), until record().
  private pending: PendingWrite | undefined;
  // The projection of the edit being applied, from begin() or pend() until record().
  private writer: number | undefined;
  // The buffer record() last started a new chain at, kept only while it is still the chain's start.
  private recordedStart: string | undefined;
  // Per projection, per row (`lineStart lineEnd`), the versions acknowledged to that page, oldest first.
  private readonly acked = new Map<number, Map<string, number[]>>();
  // Per projection, per row, every version acknowledged to that page, delivered or not, with the row
  // source it gave the page, kept across the restarts and latches that clear `acked`, because the page
  // still echoes the last one it applied. No edit is carried from a version the chain no longer holds.
  private readonly sent = new Map<number, Map<string, Map<number, string>>>();

  private static rowText(source: string, msg: { lineStart: number; lineEnd: number }): string {
    return physicalLines(source).slice(msg.lineStart - 1, msg.lineEnd).join("\n");
  }

  private static rowKey(msg: { lineStart: number; lineEnd: number }): string {
    return `${msg.lineStart} ${msg.lineEnd}`;
  }

  private get endSeq(): number {
    return this.startSeq + this.writes.length;
  }

  private bufferAt(seq: number): string | undefined {
    if (this.start === undefined || seq < this.startSeq || seq > this.endSeq) {
      return undefined;
    }
    return seq === this.startSeq ? this.start : this.writes[seq - this.startSeq - 1].after;
  }

  /**
   * Whether every write after position `from` on a row overlapping `msg`'s row is on exactly that row
   * and passes `ok`. Writes on rows that do not overlap it are skipped: an in-place write leaves them as
   * they were.
   */
  private rowWritesSince(from: number, msg: EditMessage, ok: (w: ChainWrite) => boolean): boolean {
    for (let i = Math.max(0, from - this.startSeq); i < this.writes.length; i++) {
      const w = this.writes[i];
      if (w.lineEnd < msg.lineStart || w.lineStart > msg.lineEnd) {
        continue;
      }
      if (w.lineStart !== msg.lineStart || w.lineEnd !== msg.lineEnd || !ok(w)) {
        return false;
      }
    }
    return true;
  }

  /** Start a new chain at `buffer`; only a kept projection projected from exactly `buffer` keeps a base. */
  private restart(buffer: string): void {
    this.start = buffer;
    this.startSeq = ++this.seqCounter;
    this.writes = [];
    this.recordedStart = undefined;
    this.acked.clear();
    for (const p of this.projections.values()) {
      p.base = p.source === buffer ? this.startSeq : undefined;
    }
  }

  /** Delete the entries of `byProjection` for projections no longer kept. */
  private dropUnkept(byProjection: Map<number, unknown>): void {
    for (const id of [...byProjection.keys()]) {
      if (!this.projections.has(id)) {
        byProjection.delete(id);
      }
    }
  }

  /** The next arrival number, for a message the provider has just received ({@link EditMessage.arrival}). */
  arrive(): number {
    return ++this.arrivals;
  }

  /**
   * Settle `pending`: at chain position `seq`, or discarded when `seq` is `undefined`. A projection
   * awaiting it takes that position as its base when the chain holds its buffer there, or none.
   */
  private settle(pending: PendingWrite, seq: number | undefined): void {
    pending.seq = seq;
    for (const p of this.projections.values()) {
      if (p.awaiting === pending) {
        p.base = seq !== undefined && this.bufferAt(seq) === p.source ? seq : undefined;
        p.awaiting = undefined;
      }
    }
  }

  /**
   * The drain is about to apply an edit the page of projection `projection` posted. {@link project}
   * keeps that projection until {@link record} records the edit, so a render that finishes while the
   * edit's rewrite is computed cannot drop the page record() places the write by.
   */
  begin(projection: number | undefined): void {
    this.writer = projection;
  }

  /**
   * Register `write`, which the page of projection `projection` posted, before it is applied to the
   * document. The next {@link record} settles it: it takes the position `record` gives it when `record`
   * records exactly this write, and is discarded otherwise. A write still pending when another is
   * registered is discarded. Registering changes no position in the chain.
   */
  pend(write: AppliedRewrite, projection: number | undefined): void {
    const previous = this.pending;
    this.writer = projection;
    this.pending = { before: write.before, after: write.after, projection, seq: undefined };
    if (previous !== undefined) {
      this.settle(previous, undefined);
    }
  }

  /**
   * What render read when it read `source`. Call it where render reads the buffer, and pass it to
   * {@link project}. `source` is named by the pending write when it is that write's output, and by the
   * chain's end position when it is exactly the chain's end buffer; otherwise it has no position.
   */
  mark(source: string): ChainMark {
    if (this.pending !== undefined && source === this.pending.after) {
      return { kind: "pending", write: this.pending };
    }
    return { kind: "seq", seq: source === this.bufferAt(this.endSeq) ? this.endSeq : undefined };
  }

  /**
   * The page now shows projection `id`, projected from `source`, which render read as `at`. A buffer
   * read at a position keeps it while the chain still holds that buffer there. A buffer read as a
   * pending write's output takes that write's recorded position, or awaits it while the write is still
   * pending. Any other buffer is placed at the chain's end only when it is exactly the end buffer: a
   * page whose rows are the end's rows shows every write before the end. A projection with no position
   * and no pending write is placed at the chain's start when its buffer is the one {@link record} last
   * started a new chain at and the chain still starts there, and otherwise starts a new chain at it.
   */
  project(id: number, source: string, at?: ChainMark): void {
    let seq: number | undefined;
    let awaiting: Readonly<PendingWrite> | undefined;
    if (at === undefined) {
      seq = this.endSeq;
    } else if (at.kind === "seq") {
      seq = at.seq;
    } else if (at.write === this.pending) {
      awaiting = source === at.write.after ? at.write : undefined;
    } else {
      seq = at.write.seq;
    }
    let base = seq !== undefined && this.bufferAt(seq) === source ? seq : undefined;
    if (base === undefined && awaiting === undefined && source === this.bufferAt(this.endSeq)) {
      base = this.endSeq;
    }
    // A render of the buffer record() last started a new chain at, for example one that read it before
    // that write was recorded, is placed at the chain's start: restarting would drop the writes since,
    // which rebase() still checks one by one. Only a start record() made, because a start a render
    // made may be a buffer an undo produced.
    if (base === undefined && awaiting === undefined && source === this.recordedStart) {
      base = this.startSeq;
    }
    const prevId = this.latest;
    const prev = prevId === undefined ? undefined : this.projections.get(prevId);
    // The page whose edit the drain is applying: record() needs its projection to place the write.
    const writerId = this.writer;
    const writer = writerId === undefined ? undefined : this.projections.get(writerId);
    this.projections = new Map();
    this.latest = id;
    if (writerId !== undefined && writer !== undefined) {
      this.projections.set(writerId, writer);
    }
    if (base === undefined && awaiting === undefined) {
      this.restart(source); // the writer's projection keeps a base only when projected from `source`
      this.projections.set(id, { source, base: this.startSeq, awaiting: undefined });
      this.dropUnkept(this.sent);
      return;
    }
    if (prevId !== undefined && prev !== undefined) {
      this.projections.set(prevId, prev);
    }
    this.projections.set(id, { source, base, awaiting });
    const bases = [...this.projections.values()].flatMap((p) => (p.base === undefined ? [] : [p.base]));
    this.dropUnkept(this.acked);
    this.dropUnkept(this.sent);
    // Drop the writes before the oldest kept base. Positions, not buffer text, so a value retyped back
    // or a render that finished out of order can never drop a kept projection's own buffer. A pending
    // write is recorded at the chain's end, so no trim drops the position a projection awaits.
    if (bases.length === 0) {
      return;
    }
    const oldest = Math.min(...bases);
    const buffer = this.bufferAt(oldest);
    if (oldest > this.startSeq && buffer !== undefined) {
      this.writes = this.writes.slice(oldest - this.startSeq);
      this.start = buffer;
      this.startSeq = oldest;
      this.recordedStart = undefined;
    }
  }

  /**
   * Record what applying `msg` through `kind` wrote (`undefined` when nothing was written), and settle
   * the pending write ({@link pend}): it takes this write's position when it is exactly this write and
   * the write is recorded, and is discarded otherwise. Returns the acknowledgement to post to the page,
   * when the page shows everything written on the row.
   */
  record(msg: EditMessage, write: AppliedRewrite | void, kind: EditKind): RowSourceAck | undefined {
    const pending = this.pending;
    this.pending = undefined;
    this.writer = undefined;
    try {
      return this.append(msg, write, kind, pending);
    } finally {
      if (pending !== undefined && pending.seq === undefined) {
        this.settle(pending, undefined); // discarded: not recorded, or not exactly the write recorded
      }
    }
  }

  /** {@link record}'s write; settles `pending` at the write's position when it is exactly this write. */
  private append(
    msg: EditMessage,
    write: AppliedRewrite | void,
    kind: EditKind,
    pending: PendingWrite | undefined,
  ): RowSourceAck | undefined {
    if (write === undefined) {
      return undefined;
    }
    const id = msg.projection;
    const p = id === undefined ? undefined : this.projections.get(id);
    const row = rowAfterRewrite(msg, write);
    if (id === undefined || p === undefined || row === undefined) {
      this.latch();
      return undefined;
    }
    if (this.start === undefined || write.before !== this.bufferAt(this.endSeq)) {
      if (write.before !== p.source) {
        this.latch();
        return undefined;
      }
      this.restart(p.source); // a new chain, from a write that read its own projection's buffer
      this.recordedStart = p.source;
    }
    const seq = ++this.seqCounter;
    this.writes.push({
      after: write.after,
      arrival: msg.arrival,
      lineStart: msg.lineStart,
      lineEnd: msg.lineEnd,
      name: msg.name,
      kind,
      projection: id,
    });
    if (pending !== undefined && write.before === pending.before && write.after === pending.after) {
      this.settle(pending, seq);
    }
    if (kind !== "typed" || id !== this.latest || p.base === undefined) {
      return undefined;
    }
    const key = QueuedEditRebaser.rowKey(msg);
    const rows = this.acked.get(id) ?? new Map<string, number[]>();
    const versions = rows.get(key) ?? [];
    const from = versions.length > 0 ? versions[versions.length - 1] : p.base;
    const fromBuffer = this.bufferAt(from);
    const shown = this.rowWritesSince(from, msg, (w) => w.kind === "typed" && w.projection === id);
    if (fromBuffer === undefined || !shown) {
      return undefined;
    }
    versions.push(seq);
    rows.set(key, versions);
    this.acked.set(id, rows);
    const sentRows = this.sent.get(id) ?? new Map<string, Map<number, string>>();
    sentRows.set(key, (sentRows.get(key) ?? new Map<number, string>()).set(seq, row));
    this.sent.set(id, sentRows);
    return {
      command: "rowSource",
      projection: id,
      handler: msg.handler,
      lineStart: msg.lineStart,
      lineEnd: msg.lineEnd,
      from: QueuedEditRebaser.rowText(fromBuffer, msg),
      to: row,
      version: seq,
    };
  }

  /** End the chain: no edit is rebased until a write or a projection starts a new one. */
  latch(): void {
    this.start = undefined;
    this.writes = [];
    this.recordedStart = undefined;
    this.acked.clear();
    for (const p of this.projections.values()) {
      p.base = undefined;
    }
  }

  /** `msg` with its `expectSrc` rebased onto the live row's text, or `msg` unchanged. */
  rebase(msg: EditMessage, readSource: () => string): EditMessage {
    const id = msg.projection;
    const p = id === undefined ? undefined : this.projections.get(id);
    if (msg.expectSrc === undefined || id === undefined || p === undefined) {
      return msg;
    }
    if (msg.rowVer === undefined) {
      if (p.base === undefined || p.base === this.endSeq || !this.shows(p.base, id, msg)) {
        return msg; // no base, nothing written since it, or a write since that the page does not show
      }
      const live = readSource();
      return live === this.bufferAt(this.endSeq) ? QueuedEditRebaser.withRow(msg, live) : msg;
    }
    if (this.sent.get(id)?.get(QueuedEditRebaser.rowKey(msg))?.get(msg.rowVer) !== msg.expectSrc) {
      return msg; // a version the host never sent this page for this row, or not with that row
    }
    const projected = { ...msg, expectSrc: QueuedEditRebaser.rowText(p.source, msg) };
    // The chain's buffers line up with the page's rows only while the page has a base in it.
    if (p.base !== undefined && !this.shows(p.base, id, projected)) {
      return msg; // a write since the page's base that the page does not show
    }
    const live = readSource();
    if (p.base !== undefined && live === this.bufferAt(this.endSeq)) {
      // From the acknowledged version; a version a restart has since dropped names no position in the
      // chain, since none is reused. Failing that, for example after an undo of the acknowledged write,
      // from the page's base with the row the page was projected with.
      return QueuedEditRebaser.withRow(this.shows(msg.rowVer, id, msg) ? msg : projected, live);
    }
    // Not carried. When the live buffer is exactly the page's projected buffer, or, while the page has
    // a base, one the chain holds, every row is where the page has it; when its row is also the row the
    // page was projected with, as after an undo of the acknowledged write, send that row, as main does.
    const aligned =
      live === p.source ||
      (p.base !== undefined && (live === this.start || this.writes.some((w) => w.after === live)));
    return aligned && QueuedEditRebaser.rowText(live, msg) === projected.expectSrc ? projected : msg;
  }

  /**
   * Whether `msg`, from the page of projection `id`, may be carried from chain position `base`: the
   * chain holds `base`, the page shows `msg.expectSrc` as that buffer's row, and the page shows every
   * write since on the row that the edit would be carried over.
   */
  private shows(base: number, id: number, msg: EditMessage): boolean {
    const from = this.bufferAt(base);
    if (from === undefined || QueuedEditRebaser.rowText(from, msg) !== msg.expectSrc) {
      return false;
    }
    return this.rowWritesSince(
      base,
      msg,
      (w) =>
        w.name !== msg.name ||
        (w.kind === "typed" &&
          w.projection === id &&
          !(msg.arrival !== undefined && w.arrival !== undefined && w.arrival > msg.arrival)),
    );
  }

  /** `msg` with the row's text in `liveSource` as its `expectSrc`. */
  private static withRow(msg: EditMessage, liveSource: string): EditMessage {
    const live = QueuedEditRebaser.rowText(liveSource, msg);
    return live === msg.expectSrc ? msg : { ...msg, expectSrc: live };
  }
}

// ---- HTML rendering (pure; the provider wraps this body in a CSP/nonce shell) -----------------------

/** Escape a string for safe interpolation into HTML text or a double-quoted attribute. */
export function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const INDENT_PX = 20; // per nesting level

/**
 * Render the parameter form for a row. A param whose name is in `editable` renders as an ENABLED input
 * carrying the edit coordinates (handler + line range + param name) the webview posts on change; every
 * other param stays disabled + read-only. `code`/`control` rows pass an empty `editable` set, so they
 * remain entirely view-only (ADR 0076 §5). Pure — every dynamic value is HTML-escaped.
 */
// (action, param) pairs whose value is an HL7 path/segment the field picker (ADR 0104 §2.3) can drive.
// The pick writes the chosen literal through the SAME edit/lens-rewrite splice a typed edit uses, so it is
// only ever offered on an already-editable literal slot — never on `value`, `occurrence`, `repetition`, or
// a code/control row.
const HL7_PATH_PARAMS: Record<string, string[]> = {
  set_field: ["path"],
  read_field: ["path"],
  copy_field: ["src", "dst"],
  append_to_field: ["path"],
  format_date: ["path"],
  convert_case: ["path"],
  code_lookup: ["path"],
};

/** Whether `param` of `action` is a pickable HL7 path (`"path"`) or a segment-only slot (`"segment"`). */
export function pickMode(action: string | undefined, param: string): "path" | "segment" | undefined {
  if (action === "delete_segment" && param === "segment_id") return "segment";
  return action && HL7_PATH_PARAMS[action]?.includes(param) ? "path" : undefined;
}

// ---- op parameter schema (BACKLOG #1760) -------------------------------------------------------------
//
// The IDE drives each EDITABLE param's input WIDGET from the engine's own type hints instead of a
// hand-maintained per-op input table (a second source of truth that drifts from the signatures). The
// toolkit emits it as `messagefoundry-toolkit lens schema --json` (messagefoundry_toolkit/lens_schema.py);
// the IDE shells it via cli.lensSchema() and threads it through the pure renderer below. This WIDENS what an
// already-recognized, already-editable row exposes as a richer control — it does NOT widen the
// recognition grammar or make any new param editable (the editable gating is unchanged, ADR 0076 §5).

/** One parameter's schema entry, as `lens schema` emits it (see lens_schema.py's module docstring). */
export interface OpParamSchema {
  name: string;
  // The minimal, stable kind vocabulary the engine emits. `unknown` (and any absent op) falls back to a
  // plain text input, so an unrecognized hint never breaks the form.
  kind: "str" | "int" | "float" | "bool" | "enum" | "list" | "codeset" | "unknown";
  required: boolean;
  keyword_only: boolean;
  choices?: string[]; // enum kinds only
  default?: string | number | boolean | null; // present only when the default is a JSON scalar
  nullable?: boolean; // an `X | None` slot
}

/** The whole `lens schema` payload: op-name -> its editable params. */
export type OpSchema = Record<string, OpParamSchema[]>;

/** The input widget a param resolves to (a text input is the universal fallback). */
export interface WidgetSpec {
  kind: "text" | "number" | "enum";
  choices?: string[]; // enum only
  // number only: the param is an `X | None` slot, so clearing the field writes None (BACKLOG #5942).
  nullable?: boolean;
}

/**
 * Resolve the input widget for one op's param from the schema (pure — the single place the kind ->
 * widget mapping lives, so the renderer and its tests agree). An `enum` (with choices) -> a dropdown; an
 * `int`/`float` -> a validated number field; everything else — `str`, `codeset` (an expression slot, not
 * a per-row literal), `unknown`, an op ABSENT from the schema, or no schema at all -> a text input (the
 * current behavior, so an unmapped/older contract degrades cleanly).
 */
export function resolveWidget(
  op: string | undefined,
  paramName: string,
  schema: OpSchema | undefined,
): WidgetSpec {
  if (!op || !schema) {
    return { kind: "text" };
  }
  const param = schema[op]?.find((p) => p.name === paramName);
  if (!param) {
    return { kind: "text" };
  }
  if (param.kind === "enum" && param.choices && param.choices.length > 0) {
    return { kind: "enum", choices: param.choices };
  }
  if (param.kind === "int" || param.kind === "float") {
    return param.nullable === true ? { kind: "number", nullable: true } : { kind: "number" };
  }
  return { kind: "text" };
}

/** Whether `p` is a multi-line Comment's text, which an <input> cannot hold (BACKLOG #5841). */
function isMultilineNoteText(row: RowViewModel, p: ParamField): boolean {
  return row.kind === "note" && p.name === "text" && p.value.includes("\n");
}

/**
 * A multi-line Comment's text as a textarea (BACKLOG #5841), editable when `attrs` carries edit
 * coordinates, otherwise read-only and disabled like every other read-only field. `wrap="off"` keeps
 * one visual row per physical line, since the engine counts physical lines. The page reads the note's
 * span from the edit coordinates, the same span the engine's set_note checks a new text against. Pure.
 */
function noteTextareaHtml(value: string, attrs: string): string {
  const lines = value.split("\n").length;
  // The HTML parser drops one newline right after <textarea>, so one is always written there: a Comment
  // whose first line is a bare `#` (empty text) would otherwise lose that line from the field.
  const body = `\n${escapeHtml(value)}`;
  return attrs
    ? `<textarea class="edit" ${attrs} rows="${lines}" wrap="off">${body}</textarea>`
    : `<textarea readonly disabled rows="${lines}" wrap="off">${body}</textarea>`;
}

/** The edit coordinates every editable control of one param carries, echoed back on edit (F7). */
function editCoordAttrs(handlerName: string, row: RowViewModel, name: string): string {
  return (
    `data-handler="${escapeHtml(handlerName)}" ` +
    `data-line-start="${row.lineStart}" data-line-end="${row.lineEnd}" ` +
    `data-expect-src="${escapeHtml(row.expectSrc ?? "")}" ` +
    `data-name="${escapeHtml(name)}"`
  );
}

/**
 * The editable input for one param holding a literal: the widget the schema resolves, plus the HL7 field
 * picker beside a path or segment slot. This is the whole editable control on a row without modes, and
 * the `static` pane of a moded argument.
 */
function renderLiteralInputHtml(
  p: ParamField,
  handlerName: string,
  row: RowViewModel,
  schema?: OpSchema,
  blankFirst = false,
): string {
  // `blankFirst` (the static pane of a templated argument, which starts empty) gives a dropdown a blank
  // selected option, so it never shows a first choice as if it were the current value, and choosing
  // that first choice is a real change that posts.
  //
  // The row's PROJECTION-TIME source (`data-expect-src`) is echoed back on edit as `expect_src` so a
  // stale coordinate is refused, not mis-spliced (F7). An empty value shows a `[blank]` placeholder (a
  // hint, NOT a value) so a freshly-inserted template reads as "fill me in"; `placeholder` is inert on
  // submit, so the F7 round-trip is unaffected.
  //
  // BACKLOG #1760: the input WIDGET is resolved from the engine's param schema (enum -> <select>,
  // int/float -> type=number, everything else -> text). Every widget carries the IDENTICAL edit
  // coordinates (data-handler/data-line-start/data-line-end/data-expect-src/data-name) so the F7
  // stale-guard round-trip is unchanged; with no schema (the read-only callers) every param resolves
  // to `text`, so this markup is byte-identical to before.
  const attrs = editCoordAttrs(handlerName, row, p.name);
  if (isMultilineNoteText(row, p)) {
    return noteTextareaHtml(p.value, attrs);
  }
  const widget = resolveWidget(row.action, p.name, schema);
  let input: string;
  if (widget.kind === "enum" && widget.choices) {
    // A closed-set param -> a dropdown; the current value is pre-selected. When the current literal
    // is NOT one of the schema's choices (a hand-authored value the vocabulary no longer lists), it
    // is prepended as the selected option so the dropdown DISPLAYS the actual argument — otherwise a
    // <select> with no selected option shows its FIRST choice, misrepresenting an unchanged literal.
    // The out-of-set option still round-trips through the same edit splice; an empty value takes no
    // such option (the [blank] hint role is left to the choices).
    const inSet = widget.choices.includes(p.value);
    const current =
      !inSet && p.value !== ""
        ? `<option value="${escapeHtml(p.value)}" selected>${escapeHtml(p.value)}</option>`
        : blankFirst
          ? `<option value="" selected></option>`
          : "";
    const options = widget.choices
      .map(
        (c) =>
          `<option value="${escapeHtml(c)}"${c === p.value ? " selected" : ""}>` +
          `${escapeHtml(c)}</option>`,
      )
      .join("");
    input = `<select class="edit" ${attrs}>${current}${options}</select>`;
  } else if (widget.kind === "number") {
    // A number field posts a JS number (see stepsWebview.js) so the engine renders an int/float
    // literal, never a re-typed string literal (`_render_literal` renders `6` for an int but `"6"`
    // for a str — posting the string would silently retype the arg).
    // `data-nullable` tells the page a cleared field means None. Without it the page refuses a
    // cleared field rather than posting `Number("")`, which is 0 (BACKLOG #5942).
    const nullable = widget.nullable === true ? ` data-nullable="true"` : "";
    input =
      `<input type="number" class="edit" ${attrs}${nullable} ` +
      `value="${escapeHtml(p.value)}" placeholder="[blank]" />`;
  } else {
    // A route's handlers field takes comma-separated names, and `data-list` has the page post them as
    // the list the engine's set_route takes (BACKLOG #5941). Cleared, it is put back unposted.
    const list = row.kind === "route" && p.name === "handlers" ? ` data-list="true"` : "";
    input =
      `<input type="text" class="edit" ${attrs}${list} ` +
      `value="${escapeHtml(p.value)}" placeholder="[blank]" />`;
  }
  // ADR 0104 §2.3: a pickable HL7 path/segment slot gets a picker button BESIDE its input. The input is
  // NEVER removed (free-text always available); the pick writes through the SAME edit splice. Only a
  // slot with a pick button gets the horizontal `.edit-row` wrapper — every other editable field's
  // markup is byte-identical to before.
  const pm = pickMode(row.action, p.name);
  const pickBtn = pm
    ? `<button class="pickpath" ${attrs} data-mode="${pm}" data-tip="Pick an HL7 field">&#8942;</button>`
    : "";
  return pickBtn ? `<div class="edit-row">${input}${pickBtn}</div>` : input;
}

// What each mode means, for the tag or selector beside a moded argument (ADR 0076 Amendment E).
const MODE_TIPS: Readonly<Record<ParamMode, string>> = {
  static: "Static: a fixed value, written as a literal",
  templated: "Templated: text with HL7 field values filled in (an empty field writes empty text)",
  dynamic:
    "Dynamic: an expression the Steps view cannot write back. It is read-only here; edit it in the " +
    "code view",
};

// The tip on a moded argument that offers no write at all, by its mode.
const READ_ONLY_TIPS: Readonly<Record<ParamMode, string>> = {
  static: "Shown for reference; the Steps view does not edit this argument",
  templated:
    "Read-only here: a template goes only into a value argument, so edit this one in the code view",
  dynamic: MODE_TIPS.dynamic,
};

/** One template part as an editable chip: a text run, or a field path with its picker. */
function renderTemplatePartHtml(part: TemplatePart): string {
  const remove = `<button type="button" class="tpart-del" data-tip="Remove this part">Remove</button>`;
  if ("path" in part) {
    return (
      `<span class="tpart" data-part="path">` +
      `<input type="text" class="tpart-input" aria-label="Field path" value="${escapeHtml(part.path)}" ` +
      `placeholder="[field]" />` +
      `<button type="button" class="tpart-pick" data-tip="Pick an HL7 field">&#8942;</button>` +
      remove +
      `</span>`
    );
  }
  return (
    `<span class="tpart" data-part="text">` +
    `<input type="text" class="tpart-input" aria-label="Text" value="${escapeHtml(part.text)}" ` +
    `placeholder="[text]" />` +
    remove +
    `</span>`
  );
}

/**
 * The parts editor of a templated argument (BACKLOG #237 step 3). It edits PARTS, never Python: text
 * runs and field paths, which the webview posts as `{"parts": [...]}` for the engine to render. A picked
 * field arrives as a `{path}` part through the provider's picker. `source` is shown read-only above the
 * editor when the argument is a template the engine could not read as parts.
 */
function renderTemplateEditorHtml(
  parts: readonly TemplatePart[],
  handlerName: string,
  row: RowViewModel,
  name: string,
  source: string | undefined,
): string {
  const noPartsForm =
    source === undefined
      ? ""
      : `<input type="text" class="tsource" readonly disabled value="${escapeHtml(source)}" ` +
        `data-tip="This template has no parts form. Add a field to write a new template in its place." />`;
  // The two `.tpart-blank` templates are the empty chips "Add text" and "Add field" clone, so the webview
  // never builds chip markup of its own that could drift from this renderer's. The hint is shown while
  // the webview holds a template back because it has no filled-in field yet (see stepsWebview.js).
  return (
    noPartsForm +
    `<div class="tparts" ${editCoordAttrs(handlerName, row, name)}>` +
    `<template class="tpart-blank" data-part="text">${renderTemplatePartHtml({ text: "" })}</template>` +
    `<template class="tpart-blank" data-part="path">${renderTemplatePartHtml({ path: "" })}</template>` +
    parts.map(renderTemplatePartHtml).join("") +
    `<span class="tpart-add">` +
    `<button type="button" class="tpart-add-text" data-tip="Add a run of text">Add text</button>` +
    `<button type="button" class="tpart-add-path" data-tip="Add an HL7 field value">Add field</button>` +
    `</span>` +
    `<span class="tpart-hint" hidden>Not saved yet: a template needs every field filled in, and at ` +
    `least one field. For plain text, switch to static.</span>` +
    `</div>`
  );
}

/**
 * One moded argument (ADR 0076 Amendment E, BACKLOG #237 step 3): its mode, a mode selector when more
 * than one mode may be written, and one editing pane per writable mode.
 *
 * The modes offered are exactly `writable` ({@link paramWritableModes}), which only ever names writes an
 * engine list grants. With no writable mode the argument renders read-only with its mode named, which is
 * how a dynamic argument always renders: its verbatim source, disabled. Switching the selector only
 * shows another pane; nothing is written until a value is committed in it, so a switch alone never
 * changes the file.
 */
function renderModedFieldHtml(
  p: ParamField,
  view: ParamModeView,
  writable: readonly ParamMode[],
  handlerName: string,
  row: RowViewModel,
  schema?: OpSchema,
): string {
  const mode = view.mode;
  const label = `<label>${escapeHtml(p.name)}</label>`;
  const tag = (tip: string): string =>
    `<span class="mode-tag" data-tip="${escapeHtml(tip)}">${mode}</span>`;
  const open = `<div class="field moded" data-mode="${mode}">`;
  // A mode that cannot write its own current shape is read-only, whatever else is listed: a pane in
  // another mode would replace an argument this view cannot show faithfully in an editor.
  if (!writable.includes(mode)) {
    return (
      open +
      `<div class="mode-head">${label}${tag(READ_ONLY_TIPS[mode])}</div>` +
      `<input type="text" readonly disabled value="${escapeHtml(p.value)}" /></div>`
    );
  }
  const selector =
    writable.length > 1
      ? `<select class="mode-select" data-name="${escapeHtml(p.name)}" ` +
        `aria-label="${escapeHtml(`Input mode for ${p.name}`)}">` +
        writable
          .map(
            (m) =>
              `<option value="${m}"${m === mode ? " selected" : ""} title="${escapeHtml(MODE_TIPS[m])}">` +
              `${m}</option>`,
          )
          .join("") +
        `</select>`
      : tag(MODE_TIPS[mode]);
  const panes = writable.map((m) => {
    const hidden = m === mode ? "" : " hidden";
    if (m === "static") {
      // A templated argument switched to static starts empty: its f-string is not a literal to edit.
      const literal: ParamField = { name: p.name, value: mode === "static" ? p.value : "" };
      return (
        `<div class="mode-pane" data-pane="static"${hidden}>` +
        renderLiteralInputHtml(literal, handlerName, row, schema, mode !== "static") +
        `</div>`
      );
    }
    // Templated. A templated argument edits the engine's parts. One with no parts form shows its source
    // and starts an empty template. A static argument switched to templated starts from its literal as
    // one text run, so adding a field keeps the text it had.
    let parts: readonly TemplatePart[];
    let source: string | undefined;
    if (mode === "templated") {
      parts = view.parts ?? [];
      source = view.parts ? undefined : p.value;
    } else {
      parts = p.value !== "" ? [{ text: p.value }] : [];
    }
    return (
      `<div class="mode-pane" data-pane="templated"${hidden}>` +
      renderTemplateEditorHtml(parts, handlerName, row, p.name, source) +
      `</div>`
    );
  });
  return open + `<div class="mode-head">${label}${selector}</div>` + panes.join("") + `</div>`;
}

function renderParamsHtml(
  params: ParamField[],
  editable: Set<string>,
  handlerName: string,
  row: RowViewModel,
  schema?: OpSchema,
): string {
  if (params.length === 0) {
    return "";
  }
  const fields = params
    .map((p) => {
      // A moded argument (the engine sent param_modes for it) renders by its mode. Every other argument,
      // and every argument of a row whose engine sent no modes, renders exactly as it did before modes.
      const view = ownModeView(row, p.name);
      if (view !== undefined) {
        const writable = handlerName ? paramWritableModes(row, p.name) : [];
        return renderModedFieldHtml(p, view, writable, handlerName, row, schema);
      }
      const label = `<label>${escapeHtml(p.name)}</label>`;
      if (editable.has(p.name)) {
        return `<div class="field">${label}${renderLiteralInputHtml(p, handlerName, row, schema)}</div>`;
      }
      if (isMultilineNoteText(row, p)) {
        // An input would drop the line breaks, so a read-only multi-line Comment keeps its textarea.
        return `<div class="field">${label}${noteTextareaHtml(p.value, "")}</div>`;
      }
      return (
        `<div class="field">${label}` +
        `<input type="text" readonly disabled value="${escapeHtml(p.value)}" /></div>`
      );
    })
    .join("");
  return `<div class="params">${fields}</div>`;
}

/**
 * Render the per-row STRUCTURAL affordances (move up/down, delete) of a writable projection (a known
 * `handlerName`): move on a {@link isRowMovable} row, delete on a {@link RowViewModel.deletable} one.
 * A `code` row gets neither. Each button carries the row's edit coordinates + its projection-time source
 * (`data-expect-src`) for the F7 stale guard. Pure.
 *
 * NOTE: the per-row ＋ (add-step-after) button was REPLACED by the top-of-lens INSERT TOOLBAR (a native
 * <select> + green Add that inserts at the SELECTED row, ADR 0076 §5 / BACKLOG #222). Delete + move stay.
 */
function renderRowActionsHtml(row: RowViewModel, handlerName: string): string {
  // ↑/↓ appear on any MOVABLE row (an action/lookup/send row or a whole if/for block); the client greys
  // the ↑ on the first sibling and the ↓ on the last (a reorder never crosses a suite edge).
  // BACKLOG #5944: the trash keys on `deletable`, not on movability, so a Comment (deletable, not
  // movable) gets it. A control row has no `deletable` (buildRowViewModel says why).
  if (!handlerName || (!row.movable && !row.deletable)) {
    return "";
  }
  const coords =
    `data-handler="${escapeHtml(handlerName)}" data-line-start="${row.lineStart}" ` +
    `data-line-end="${row.lineEnd}" data-expect-src="${escapeHtml(row.expectSrc ?? "")}"`;
  const btn = (op: string, glyph: string, title: string): string =>
    `<button class="rowop" data-op="${op}" ${coords} data-tip="${escapeHtml(title)}">${glyph}</button>`;
  const buttons: string[] = [];
  if (row.movable) {
    buttons.push(
      btn("moveUp", "&#8593;", "Move up one step (walks into / out of blocks)"),
      btn("moveDown", "&#8595;", "Move down one step (walks into / out of blocks)"),
    );
  }
  if (row.deletable) {
    buttons.push(btn("deleteRow", "&#128465;", "Delete this row"));
  }
  // ADR 0104 fan-out: a per-row "＋ dest" on a real send (not the `return []` filter) adds another
  // destination — appending into the accumulator, or converting a returned send up to it.
  if (row.movable && row.kind === "send" && !row.filtered) {
    buttons.push(btn("addDestination", "&#65291;", "Add another destination (fan out)"));
  }
  return `<span class="row-actions">${buttons.join("")}</span>`;
}

/** Render one row as a nested list item. Pure — every dynamic value is escaped. `handlerName` scopes an
 * editable field's edit coordinates + the structural affordances (phase 3); omit it (read-only callers)
 * to keep every field disabled and hide the structural buttons. */
export function renderRowHtml(
  row: RowViewModel,
  handlerName = "",
  schema?: OpSchema,
  role: "handler" | "router" = "handler",
): string {
  const indent = `style="margin-left:${row.nesting * INDENT_PX}px"`;
  const badge = row.badge ? `<span class="badge">${escapeHtml(row.badge)}</span>` : "";
  const subtitle = row.subtitle ? `<span class="subtitle">${escapeHtml(row.subtitle)}</span>` : "";
  const liveTip = row.liveValueKind === "warning" ? LIVE_LOOKUP_TIP : LIVE_VALUE_TIP;
  const liveClass = row.liveValueKind === "warning" ? "live warn" : "live";
  const live = row.liveValue
    ? `<span class="${liveClass}" data-tip="${escapeHtml(liveTip)}">${escapeHtml(row.liveValue)}</span>`
    : "";
  // A field is editable only when the handler name is known (the write path); read-only callers pass "".
  const editable = new Set(handlerName ? (row.editableParams ?? []) : []);
  // A note with no text field (a pragma) shows its verbatim lines read-only, as a code row does, rather
  // than a blank body (BACKLOG #5841).
  const body =
    row.kind === "code" || (row.kind === "note" && row.params.length === 0)
      ? `<pre class="code">${escapeHtml(row.code ?? "")}</pre>`
      : renderParamsHtml(row.params, editable, handlerName, row, schema);
  const lineLabel =
    row.lineStart === row.lineEnd ? `line ${row.lineStart}` : `lines ${row.lineStart}–${row.lineEnd}`;
  // A MOVABLE row (an action/lookup/send row, or a whole if/for block via its header row) is a drag SOURCE
  // and a drop TARGET for the reorder; a code / elif / else row is not. `data-suite` groups true siblings so
  // the ↑/↓ arrows stay suite-confined; the DRAG path may cross suites (the block re-indents to the landing
  // suite) — the engine stays authoritative on the re-indent + the empty-source/into-self/stale refusals.
  // Movable rows are real drag SOURCES. A `code` row is ALSO marked draggable, but ONLY so a drag ATTEMPT
  // can be intercepted and answered with "edit it in the code editor" — it stays read-only (the page script
  // cancels the drag on dragstart and never treats a code row as a drop target). See stepsView.ts.
  const draggable = handlerName && (row.movable || row.kind === "code") ? ` draggable="true"` : "";
  // ADR 0104 fan-out: a `row-scaffold` class mutes the managed `sends = []` / `return sends` boundary.
  const scaffoldClass = row.scaffold ? " row-scaffold" : "";
  // Every row carries its anchor coordinates + projection-time source + kind on the <li> so the webview's
  // ROW-SELECTION model (the toolbar Add's insert location) can read them; `tabindex` makes a selected row
  // keyboard-focusable. `data-is-return` (the precomputed isReturnRow) lets the client derive the insert
  // position (a return / scaffold footer → before; a mid-body append → after) without duplicating the rule.
  return (
    `<li class="row row-${escapeHtml(row.kind)}${scaffoldClass}"${draggable} ${indent} tabindex="0" ` +
    `data-handler="${escapeHtml(handlerName)}" data-line-start="${row.lineStart}" ` +
    `data-line-end="${row.lineEnd}" data-expect-src="${escapeHtml(row.expectSrc ?? "")}" ` +
    `data-kind="${escapeHtml(row.kind)}" data-nesting="${row.nesting}" data-suite="${escapeHtml(row.suite ?? "")}" ` +
    // ADR 0104 fan-out flags for the CSP-isolated webview mirror: `data-appended` (a mid-body send),
    // `data-scaffold` (the muted init/footer), `data-is-return` (the terminal-return test).
    `data-appended="${row.appended ? "true" : ""}" data-scaffold="${escapeHtml(row.scaffold ?? "")}" ` +
    `data-is-return="${row.isReturn ? "true" : ""}" data-filtered="${row.filtered ? "true" : ""}" ` +
    // ADR 0076 Amendment A: a PRAGMA note is read-only, so the webview mirror greys its edit/delete/move
    // controls rather than letting the user discover the engine's refusal as an error toast (F6).
    `data-pragma="${row.pragma ? "true" : ""}" ` +
    // BACKLOG #1505: a Read Field binds a name, so the mirror greys its delete/move items (the engine
    // refuses both). `movable` is already false for it, which drops its arrows, drag and cut.
    `data-binding-read="${isBindingRead(row) ? "true" : ""}" ` +
    // ADR 0076 Amendment D: the enclosing element's role, so the Add-palette can grey the items this
    // role may not author rather than letting the user meet the engine's refusal as an error toast (F6).
    `data-role="${escapeHtml(role)}" ` +
    // data-control (control rows only) lets the DnD layer include an elif/else CONTINUATION when it walks a
    // dropped-after block's body to find its visual bottom (the insertion-bar anchor, insertionBarAnchor).
    `data-control="${escapeHtml(row.control ?? "")}">` +
    `<div class="row-head">` +
    `<span class="kind">${escapeHtml(row.kind)}</span>` +
    `<span class="title">${escapeHtml(row.title)}</span>` +
    subtitle +
    badge +
    live +
    `<button class="jump" data-line="${row.lineStart}" data-tip="Jump to the source line">${escapeHtml(lineLabel)}</button>` +
    renderRowActionsHtml(row, handlerName) +
    `</div>` +
    body +
    `</li>`
  );
}

/** Render one handler's Steps (header + ordered nested rows). Pure. */
export function renderHandlerHtml(handler: HandlerViewModel, schema?: OpSchema): string {
  const role = handler.role ?? "handler";
  const rows = handler.rows
    .map((r) => renderRowHtml(r, handler.handler, schema, role))
    .join("");
  return (
    `<section class="handler">` +
    `<h2>${escapeHtml(handler.handler)}` +
    `<button class="jump" data-line="${handler.defLine}" data-tip="Jump to the handler definition">def line ${handler.defLine}</button>` +
    `</h2>` +
    `<ol class="rows">${rows}</ol>` +
    `</section>`
  );
}

/** Render every handler's Steps body (the provider wraps this in the CSP/nonce page shell). Pure.
 * `schema` (BACKLOG #1760) drives each editable param's widget; omitted -> every param is a text input. */
export function renderHandlersHtml(handlers: HandlerViewModel[], schema?: OpSchema): string {
  if (handlers.length === 0) {
    return `<p class="empty">No handlers to show.</p>`;
  }
  return handlers.map((h) => renderHandlerHtml(h, schema)).join("");
}

/**
 * Render the single, hidden row context-menu template the webview positions on right-click (BACKLOG #222
 * follow-up to ADR 0100 — its own note called a "right-click row menu … a follow-up"). Rendered
 * SERVER-SIDE so the insert catalog is the same {@link INSERT_ACTION_LABELS} single source of truth the
 * toolbar uses and NO markup is built by `innerHTML` in the strict-CSP webview — the script only
 * shows/positions/enables/dismisses this node and posts the SAME `insertToolbar`/`deleteRow`/`moveTo`
 * messages the toolbar Add + row ↑/↓/🗑 already post (no second execution path). Insert is a two-level
 * submenu (before / after → one item per insertable action); Delete / Move up / Move down are leaves. The
 * webview greys items per {@link contextMenuEnablement}. Pure — every label/value is HTML-escaped.
 */
export function renderStepsContextMenuHtml(): string {
  // The full ADR 0106 palette, grouped. Each item carries data-item-id (the ADD_MENU_BY_ID allowlist key
  // the provider validates) and, for a clause insert, data-anchor="if_chain" so the webview greys it off a
  // non-if row. Delete/Move enablement still comes from contextMenuEnablement.
  const actionItems = (position: "before" | "after"): string =>
    addMenuGroups()
      .map(
        ({ group, items }) =>
          `<div class="ctx-group-label" role="presentation">${escapeHtml(group)}</div>` +
          items
            .map(
              (item) =>
                `<button type="button" class="ctx-item" role="menuitem" ` +
                `data-cmd="insert" data-position="${position}" data-item-id="${escapeHtml(item.id)}"` +
                (item.anchorConstraint ? ` data-anchor="${escapeHtml(item.anchorConstraint)}"` : "") +
                ` data-role-scope="${escapeHtml(roleScopeAttr(item))}"` +
                `>${escapeHtml(item.label)}</button>`,
            )
            .join(""),
      )
      .join("");
  const insertParent = (position: "before" | "after", label: string): string =>
    `<div class="ctx-sub">` +
    `<button type="button" class="ctx-item ctx-parent" role="menuitem" aria-haspopup="true" ` +
    `data-sub="${position}">${escapeHtml(label)}<span class="ctx-arrow" aria-hidden="true">&#9656;</span></button>` +
    `<div class="ctx-menu ctx-submenu" role="menu" data-for="${position}">${actionItems(position)}</div>` +
    `</div>`;
  const leaf = (cmd: string, label: string): string =>
    `<button type="button" class="ctx-item" role="menuitem" data-cmd="${escapeHtml(cmd)}">${escapeHtml(label)}</button>`;
  return (
    `<div id="stepsCtxMenu" class="ctx-menu ctx-root" role="menu" hidden>` +
    insertParent("before", "Insert before") +
    insertParent("after", "Insert after") +
    // ADR 0104 fan-out: "Add destination" on a Send row (enabled by the webview only on a real, non-filter
    // send) — the discoverable sibling of the per-row "＋ dest" button.
    leaf("addDestination", "Add destination") +
    `<div class="ctx-sep" role="separator"></div>` +
    leaf("deleteRow", "Delete") +
    leaf("moveUp", "Move up") +
    leaf("moveDown", "Move down") +
    `</div>`
  );
}
