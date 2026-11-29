# Code sets — translation tables (operator reference)

A **code set** is read-only reference data a code-first Router/Handler looks up by name — an Epic
diet code → a food-service value, a facility code → a downstream mnemonic. This is the operator
reference for **editing** code sets: the VS Code grid editor and the `messagefoundry codeset` CLI it
shells. For how a Handler *consumes* a code set (`code_set("name")`), the on-disk format, and the
purity/reload semantics, see [CONFIGURATION.md → "Code sets"](CONFIGURATION.md#code-sets--reference-lookup-tables-codesets).
The design record is [ADR 0033](adr/0033-gui-manageable-code-sets.md) (a sibling of the connection
editor, [ADR 0007](adr/0007-gui-manageable-connections-toml.md)).

## Where the files live

Code sets live in `codesets/` **relative to the `--config` dir** — a config bundle carries its own
reference tables and they **reload with the graph** (`POST /config/reload`). The code-set **name** is
the file's stem (`codesets/epic_diets.csv` → `"epic_diets"`). A missing `codesets/` dir is fine (no
code sets); the directory is created on the first `upsert`.

- **CSV** (`<name>.csv`) — the editable, GUI-canonical format. A header row; the **first column is the
  lookup key**. One other column → the value is that scalar (`str`); several other columns → the value
  is a `dict` `{header: cell}`. A duplicate key is a **load error** (fail loud).
- **TOML** (`<name>.toml`) — hand-authored / legacy. Summarized by `list` and shown **read-only** in
  the grid; the CLI never *writes* TOML. (A TOML-in-grid editor is a fast-follow.)

Both editors — a hand edit and a GUI save — write the same `codesets/<name>.csv`, so they are
interchangeable.

## Unmapped-value policy (on a lookup miss) — #162

A code set may declare **how a lookup miss resolves**, so a Handler stops hand-coding
`code_set(...).get(key, default)` per crosswalk. Declare it in a **sidecar** next to the code-set file,
`codesets/<name>.policy.toml`:

```toml
# codesets/epic_diets.policy.toml
kind = "default"          # none | default | passthrough | flag
default_value = "UNKNOWN"  # required iff kind = "default"
```

A Handler then calls **`code_set("epic_diets").translate(key)`**: a hit returns the mapped value; a miss
applies the policy — `default` → `default_value`, `passthrough` → the original `key`, `flag` → a
`Flagged(code_set, key)` sentinel the Handler can test (`isinstance(x, Flagged)`) and route to review.
**No sidecar (or `kind = "none"`)** is the backward-compatible default: `translate()` raises on a miss,
and `.get(key, default)` / `[key]` behave exactly as before. The sidecar is **shown read-only** in the
grid editor (authoring it in the grid is a fast-follow).

**Unmapped inputs are captured** for operator reconciliation, **re-run-safely**: the miss lookup stays a
pure function, and the values are gathered into a run-scoped, deduplicated buffer the engine drains once
after each run — as non-PHI per-set *counts* on the observability path, and (via an optional store sink)
the values keyed by `(message_id, code_set, key)` so a crash-re-run is a no-op. Captured values are
treated as **PHI** (never logged at INFO+; encrypted at rest + audited when persisted). See
[ADR 0033 → Amendment](adr/0033-gui-manageable-code-sets.md#amendment-2026-07-11--declared-unmapped-value-policy--re-run-safe-capture-backlog-162).

## The grid editor (VS Code)

The extension opens a **grid** (rows × columns of strings; the first column is the lookup key) to
**create / edit / rename / delete** a translation table. It never writes a file itself: it shells the
`messagefoundry codeset` CLI, which owns all validation and the atomic write. A CLI error comes back
inline and the grid stays open (file unchanged) so you can fix it. When the opened set is a `.toml`
file the grid is **read-only** (Save disabled).

## The `messagefoundry codeset` CLI

The CLI is **offline** (no engine start, no egress check — a code set is standalone data) and
validates against the **same loader** that runs at startup. Under `--json` it prints a single-line
JSON result on success, or `{"error": "<message>"}` (exit 1) on failure, so the IDE can surface the
loader's own wording inline.

| Command | What it does |
|---|---|
| `messagefoundry codeset list --config DIR` | Summarize every set under `codesets/` (`.csv` **and** `.toml`), sorted by name. |
| `messagefoundry codeset show --config DIR --name N` | The grid for set `N` (headers + rows); `format:"toml"` ⇒ read-only. |
| `messagefoundry codeset upsert --config DIR [--data JSON]` | Validate → write an owner-only candidate of `codesets/N.csv` → **load the candidate as the final check** → replace the live file with it; a bad save never touches the live file. DETAIL JSON comes from `--data` or stdin. |
| `messagefoundry codeset rename --config DIR --name N --to M` | Name-safety on **both** `N` and `M` (a bare stem, no separator, `..`, drive or extension), then an atomic `os.replace` of `codesets/N.<ext>` to `codesets/M.<ext>`, with its `N.policy.toml` sidecar moved to `M.policy.toml` beside it (BACKLOG #5776), and every `code_set("N")` reference rewritten to `M`. Refuses, with nothing moved, at least on a stem collision (an extension in another case, or a folder named `M.csv` or `M.toml`, included), an existing `M.policy.toml` (it would become the renamed table's policy), a table the loader refuses, a config that does not load (its references cannot be found), a reference it cannot rewrite, and a referencing file that changed after the plan. A reference write that fails comes after the table moved: the references written are restored and the table is moved back to its old name. If that move back fails, the error says where the table and its policy sidecar were left while its references read the old name, and which names to put them back under; the move back carries the sidecar before the table and is never itself undone, so a move back cut off half way leaves no table under the old name without its policy, and a reference to it finds no table, rather than running with the wrong policy, until it is fixed by hand. A reference file the failed write could not restore, and that does not read as it did before the rename, may still read the new name: then nothing is moved back, the table and its sidecar stay under the new name, and the error names, relative to the config dir, the files that may still read the new name, the files that read the old one, and where the table and its sidecar belong under the old name. On an interrupt such as Ctrl-C after the table moved, including one between two reference writes, the references written are restored first; the interrupt propagates with no error that names the files, and the outcome is logged at `ERROR`. The table and its sidecar are moved back only when no reference file is left rewritten; an interrupt during the table or sidecar move puts back whatever had moved, and a move back that fails is logged at `ERROR` with where each file was left, named relative to the config dir. A file whose state cannot be read is not taken to be absent: the move back stops and says so. When a reference file is left rewritten, the table stays under its new name and the log names, at `ERROR`, the files the rename rewrote to the new name, the files changed otherwise (such as by another editor) or that could not be read, which may read either name, and the files that still read the old name; when only some were rewritten, the config does not load until those are fixed by hand. The same holds for an interrupt or an unexpected error after a reference write failed, while its references are read again or its error is built: the references are read once more, and if that read is cut off too, the table and its sidecar stay under the new name and the log names, at `ERROR`, the files that may read the new name. Each such log line says `interrupted` for an interrupt and `failed` with the error's own type for any other error. The table is found under an extension in another case too, such as `N.CSV`, as the loader reads it; that holds for `show`, `upsert` and `remove` as well, and on such a file system its `N.policy.toml` beside it is its policy, for the loader too. A write that failed after restoring every file it wrote, then a second cut while its references are read again, still moves the table back, since those references read the old name. |
| `messagefoundry codeset remove --config DIR --name N` | Delete `codesets/N.csv` (else `.toml`) and its `N.policy.toml` sidecar, which left behind would load as a code set of its own (BACKLOG #5776). A sidecar that cannot be deleted after the table is reported by name, for removal by hand; after an interrupt it is logged at `ERROR` instead, named relative to the config dir, with the references left dangling. |

Add `--json` to any command for machine-readable output.

### DETAIL shape (for `upsert` / returned by `show`)

```json
{
  "name": "epic_diets",
  "format": "csv",
  "columns": ["code", "value"],
  "rows": [["A", "Apple"], ["B", "Banana"]]
}
```

`rows` is an **array of arrays** (`string[][]`), each row positionally aligned to `columns`; the
first column is the key. One value column ⇒ a scalar value, two or more ⇒ a `{header: cell}` dict —
exactly the loader's rule.

### The operator-supplied name is untrusted

`upsert`'s `name`, **both** of `rename`'s `--name` and `--to`, **and** the `--name` on
`show`/`remove` are all treated as **untrusted data** (CLAUDE.md §5/§8). The CLI rejects a name that
contains a path separator, `..`, an absolute / drive-prefixed path, or an embedded `.csv`/`.toml`
extension, and applies a final `resolve()` check that the target stays inside `codesets/` — so a name
can never read or write a file outside the code-sets directory.

> **`rename --name` joined that list in BACKLOG #1130 and it is a behaviour change.** It was
> previously unchecked, so a traversal source resolved outside `codesets/` and the `os.replace` below
> would have **moved that file in**, contents intact.
>
> **The consequence, stated because it is not obvious:** a code set whose file is `lab.results.csv`
> **loads fine** — `load_code_sets` returns the key `lab.results` and `codeset list` shows it — but
> its dotted stem fails the no-extension rule, so **no CLI verb can manage it.** `show` and `remove`
> already refused it; `rename` was the last one that did not, and now it does too. Such a file must
> be renamed on disk by hand.

### Validation rules (mirror the loader for CONTENT; the NAME rules are stricter)

> **The name rules do NOT mirror the loader, and this heading used to say they did.** The loader
> accepts a dotted stem such as `lab.results.csv`; the CLI's name rules refuse it. The content rules
> below do mirror the loader. Measured 2026-08-22 under BACKLOG #1130.

A bad `upsert` is rejected **before** any file is touched: a non-empty key column plus at least one
value column, unique non-empty headers, all-string cells, no row longer than `columns`, a fully-blank
row dropped while a blank-key row that carries data is rejected (fail loud — never silently dropped),
and no duplicate key. A stem that collides with an existing
`.toml` is rejected (the same ambiguity the loader fails loud on). After the write, the file is
**re-loaded** as the final authority; any failure rolls the prior content back (or unlinks a
brand-new file), so a bad edit never lands.

## Promote to apply — and the rename/remove caveat

Editing a `codesets/` file changes nothing live; the running graph adopts the change only through the
**existing audited `POST /config/reload`** (the IDE promote), exactly like a connection or handler
change.

**Removing a code set can break a handler reference.** A code set is referenced by **name** from a
Handler (`code_set("epic_diets")`), and that reference is resolved at the loader/runner. So after a
remove, a `code_set("old_name")` call raises at run time (that message's `ERROR` disposition). The
remove warns of the referrers it finds but deletes the table anyway. A plain `validate` only confirms
each *file* parses, so it **won't** catch a now-dangling reference.

**A rename rewrites the references it can find** (`impact`'s rename plan, BACKLOG #5980) and refuses,
with nothing moved, when it finds one it cannot rewrite. It still cannot see a name computed at call
time (`code_set(prefix + "_diets")`) or one reached through code the plan does not read.

> **After a rename or remove, run `messagefoundry check` before promoting.** Its dry-run actually
> executes the transforms, so it triggers the lookup and surfaces a broken `code_set(...)` reference at
> the gate rather than at the first message in production. For a remove, and for a reference a
> rename's plan cannot see, the `messagefoundry check` dry-run is the safety net.

## Out of scope

**Reference sets** ([ADR 0006](adr/0006-external-data-lookups.md)) and **`db_lookup`**
([ADR 0010](adr/0010-handler-callable-db-lookup.md)) are **not** editable here: their data is
externally owned (synced on a cadence, or a live database read), so editing it in this grid would be
overwritten by the next sync/query and is therefore meaningless. This editor governs only the
bundle-shipped, operator-owned code sets.
