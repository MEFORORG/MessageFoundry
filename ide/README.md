# MessageFoundry — VS Code extension

<img src="media/icon.png" alt="MessageFoundry" width="96" />

Author and test [MessageFoundry](../README.md) HL7 v2 interfaces from VS Code. (Operating the engine
belongs to the browser web console at `/ui`, which the IDE deep-links to — the IDE's own runtime signals
stop at a reachability pill and opt-in status/count decorations. It *can* start, stop, and restart a
**local** engine from that pill, ADR 0112.)

The extension is a **thin TypeScript UI**; the heavy lifting stays in Python. It shells out to the
`messagefoundry` CLI's JSON subcommands (`validate`, `graph`, `dryrun`, `connection`, `codeset`,
`alert`, `security`, `lens`, `generate`); `media/hl7schema.json` is generated from the CLI's
`hl7schema` ahead of time (see *Develop*).

## Features

- **Home** — an action launchpad at the top of the MessageFoundry sidebar, in four groups. **Wizards**:
  **Route Wizard** steps you through a whole interface (Inbound → Router → Handler → Outbound, wired and
  generated as one module); **Connection Wizard** opens a form (pick a type → fill key fields → it
  generates a config module, auto-named `[TYPE]_[PARTNER]_[MESSAGE]`); **Alert Wizard** opens an editor
  for the operator alert rules (ADR 0014) in the service-settings TOML's `[[alerts.rules]]` — add/remove
  first-match-wins routing/threshold rules (pure data; takes effect on the next engine restart); plus
  **Router Wizard**/**Handler Wizard**. **Test & data**: Open Test Bench, Validate Config, and
  **Generate Samples** (pick a message type → triggers → count; writes a synthetic, conformant corpus
  into `messageSetsDir` via `messagefoundry-toolkit generate` — no PHI). **Operate**: **Stage → Promote**
  (see below). And a collapsed **Setup**: **Set Up Version Control & Checks** (see below),
  **Config Repo Storage Location**, and Extension Settings. (Operational monitoring stays in the web
  console; a *local* engine is run from the status pill — see below.)
- **Set Up Version Control & Checks** (Home → *Setup*, or the command palette) — a guided, **offline,
  provider-agnostic** flow that puts a code-first project under git and runs MessageFoundry checks on
  every commit. It finds your git (or guides you to install it — `winget`/`git-scm.com`, never
  auto-run), initializes a repo (or respects an existing one), scaffolds an idempotent `.gitignore`,
  installs a local `.mefor-hooks/pre-commit` hook that runs `messagefoundry check` (with a
  `.gitattributes` LF rule so the shebang survives on Windows, and `core.hooksPath` set only if it's
  unset — never clobbering your hooks), optionally adds a remote (any URL or local/UNC path — nothing
  is contacted), and optionally makes the first commit so you watch the checks pass. The hook **fails
  open** if Python isn't available and **fails closed** on a bad config; bypass once with
  `git commit --no-verify`. A one-time prompt offers this when a config project has no repo yet
  (toggle `messagefoundry.sourceControl.autoPrompt`).
- **Stage → Promote** (Home → *Operate*) — apply your local config to a **running** engine,
  environment-aware. It (1) **stages** — runs `messagefoundry validate`; any errors block the promote
  and open in the Problems panel; (2) **picks a target** — one of `messagefoundry.environments`
  (e.g. DEV/PROD, and then which engine instance when that environment lists two or more; if none is
  configured, falls back to `messagefoundry.engineUrl`); (3) **pre-flights** —
  a dry-run `POST /config/reload {dry_run:true}` that validates the graph **against that target's
  environment**, resolving its `env()` values, so a value the target doesn't define (or a bad spec)
  fails *before* anything goes live; (4) asks you to **confirm**; (5) **promotes** — a real
  `POST /config/reload` that **atomically swaps** the live graph (quiesce-and-swap — in-flight
  deliveries keep draining; a bad/empty config is rejected and the running graph is left untouched).
  Where the engine's dual control holds `config_reload` for a second approver, step (5) instead
  reports the promote as **held**, with its approval id: nothing is live until a different user
  approves it, and the engine then loads the config as it is at that moment.
  The same config promotes to every environment — only each engine's own values differ. The engine
  **requires authentication**, so the IDE signs you in on first use (credentials → a token cached in
  VS Code SecretStorage; an expired token re-prompts); a plain-`http` off-box target is refused, and an
  `https` off-box target must be confirmed **by host name** before any credential is sent. Start the
  engine from the status pill (local only),
  `python -P -X disable-remote-debug -m messagefoundry serve --config <configDir>`, or its Windows
  service ([`docs/SERVICE.md`](../docs/SERVICE.md)).
- **Engine status pill + local engine lifecycle** — a status-bar item showing the current target and
  whether it is reachable; clicking it opens a menu of *Sign In* / *Sign Out*, *Re-check*, *Show the
  Engine Log*, **Open the Web Console** (`/ui`), *Copy the Engine Start Command*, and *Configure Engine
  Target*. For a **local, loopback** target in a trusted workspace it also offers **Start / Stop /
  Restart the Engine** and *Set Up Python Environment* (ADR 0112) — Start runs exactly
  `python -P -X disable-remote-debug -m messagefoundry serve --config <configDir>`, with no `--db`/`--env` overrides, so the
  service TOML stays the authority on store and environment. A workspace with no store yet gets the
  guided **Set Up an Engine** page instead.
- **Live HL7-aware autocomplete** (no language server): field paths inside `msg["…"]` /
  `msg.field("…")` / `msg.set("…")` from the bundled `media/hl7schema.json`, and connection/router
  names in `Send("…")` / `router="…"` from the cached graph. General Python completion comes from
  Pylance (install the Python extension).
- **Validate on save** → Problems panel (`messagefoundry validate`).
- **Editor build toolbar** — when a Python file under `configDir` is open, the editor title bar gets
  **View as Steps** (only when the file defines a `@handler`), **Test Bench**, **Validate**, and a
  **MessageFoundry** dropdown (the anvil) holding build actions (Validate, Test Bench, Stage → Promote),
  scaffolds (New Router / New Handler, Insert Element, Open Cookbook), and View as Steps; **CodeLens**
  actions (View as Steps / Test Bench / Validate / Insert Element) also sit above each `@router` /
  `@handler` / `inbound(…)` / `outbound(…)` declaration. These wrap the *real* Python editor
  (Pylance/debugpy intact).
- **Components sidebar** — the wired graph from `messagefoundry graph`, by convention name. The default
  perspective is **element-centric** — four sections, *Inbound Connections / Routers / Handlers /
  Outbound Connections* — and **Toggle Element / Flow View** switches to the by-flow chains, where an
  **Inbound** row expands to its `router → handler → outbound` path (router→handler / handler→outbound
  edges are best-effort: names written as string literals). Click a row to jump to its definition; a
  connection's **⚙ gear** opens its `connections.toml` form, or its source when it is code-authored
  (a row's context menu also offers **Edit** / **Clone Connection**), and a Handler row's inline action
  opens **View as Steps**. Title‑bar buttons: **Filter** (by name — handy at hundreds of connections),
  **Group** (None / by connection Type / by Client‑Partner, parsed from the `[TYPE]_[PARTNER]_[MESSAGE]`
  name), the perspective toggle, Test Bench, Refresh, and **Open Wiring Map**; the active
  filter/grouping shows as a banner above the list. With `messagefoundry.liveStatus.enabled` on, the
  inbound/outbound rows are decorated with live status + message counts polled from the engine's
  `GET /connections` (status words and counts only — never message content).
- **`connections.toml` form editor** — opening a `connections.toml` lands in a form built from **the
  engine you have installed**: pick a transport and it shows every setting that transport actually
  accepts, with type, default, and the engine's own explanation (essentials first, TLS/guards grouped
  and collapsed). A setting the engine marks secret offers only an environment-key box, so the file
  carries `{ env = "KEY" }` and never the value; a blank control omits the key so you inherit the
  engine default; settings this engine's version does not describe are preserved rather than dropped;
  and a save that would produce a bad endpoint, an unknown router, or a host your egress policy forbids
  is refused with the reason, file untouched. *Reopen With → Text Editor* gets the raw TOML.
- **Translation Tables sidebar + grid editor** — the code sets under `codesets/` (via
  `messagefoundry codeset`), each with its entry count and key/shape. A CSV code set opens in a **grid
  form** and gets New / Edit / Rename / Delete; a TOML-authored one opens **read-only** and cannot be
  renamed (the grid only writes CSV — TOML edits stay by hand).
- **Wiring Map** (*MessageFoundry: Open Wiring Map*, or **Show in Wiring Map** from a row) — a
  read-only, focus-first graph panel over the wiring graph: four labelled columns (inbound | router |
  handler | outbound), kind-accented nodes, and provenance-styled edges (solid = declared/literal,
  dashed = heuristic). Select/highlight, open the source, reveal in the tree — no drag-drop and no
  editing of any kind; the `.py` stays the only artifact.
- **View as Steps** (*MessageFoundry: View as Steps*, the editor title bar, or a Handler row) — a
  structured **Steps** view over a Handler `.py`: ordered, nested typed rows (action / lookup / control
  / send) with parameter forms, and read-only `code` rows for anything outside the bounded grammar, so a
  line is never hidden. It gets its structure from `messagefoundry-toolkit lens parse` and applies edits through
  `messagefoundry-toolkit lens rewrite` back into the document (undo/redo and hot-exit intact); a whole-file
  parse refusal steps aside to the plain text editor with a notice. Plain `.py` remains the only
  artifact and the only execution path.
- **Test Bench** (beaker icon on the Components view, or *MessageFoundry: Open Test Bench*) — load
  one or more `.hl7` **files** (each may contain **many messages**, split on `MSH` boundaries),
  dry-run them through the config **without sending**, and see each message's disposition. Click
  **Before/After** for an **above/below** view (raw received on top, the would-send payload below,
  changed lines highlighted) — with a **Side by side / Top‑bottom** toggle — or **Debug** to step
  through your Router/Handler under the Python debugger (`debugpy`). **Coverage / Profile** derives two
  views from one `dryrun --trace` run — which lines of each Router/Handler actually executed, and
  per-line / per-handler wall time — and **Hex** dumps the received body's bytes. The load dialog opens
  to `messagefoundry.messageSetsDir`.
- **Live Debug** (*MessageFoundry: Toggle Live Debug*, or the **MEFOR Live** status-bar item) — with it
  on, every save of a config module re-runs a dry-run against a **synthetic** sample and annotates the
  code in place: a routing/disposition summary above each `inbound()` / `@router` / `@handler`, and the
  per-line values each executed line produced. Message-derived values render **redacted by default**.
  *Reveal Values for One Run* re-runs once with real values shown for **one message**, and turns Live
  Debug on first if it is off. When the sample holds several messages, it first asks which one, by
  file name and disposition. While Live Debug is on, a click on the **Values: Hidden** status-bar item does the same. The
  next run is masked again, and *Hide Revealed Values* hides them sooner. On a masked run the
  `inbound()` summary's tooltip says only how many messages failed; the error text shows on a revealed
  run, because it can quote message data. When a run fails, the lens says so without quoting what
  the CLI printed, and so does an error from a `--json` CLI call that printed no JSON; run the command
  in a terminal to read the output. The CLI's own `{"error": ...}` message still shows as written. Use synthetic samples only. Live Debug never contacts a real engine, and the re-run is
  debounced (`messagefoundry.liveDebug.debounceMs`).
- **Cookbook** (*MessageFoundry: Open Cookbook*) — a searchable gallery of solved HL7 routing/transform
  problems (crosswalk a code, split a batch, enrich via a lookup, fan out to several outbounds, …); each
  entry inserts real, editable Python at the cursor. Fully offline — no model call, and it works with
  the Python CLI absent.
- **Security settings editor** (*MessageFoundry: Edit Security Settings*) — a form over the service
  TOML's `[security]` posture switches via `messagefoundry security show|set`. Every switch defaults to
  its secure position, and moving one to its insecure value, or a session limit above its default,
  shows a plain-language loosening warning in place; changes take effect on the next engine restart.
- **Getting-started walkthrough** — VS Code's *Get Started with MessageFoundry*: nine cards from
  pointing at an engine and opening the config dir, through Connection → Route → Insert Element → Test
  Bench → Live Debug → Cookbook, to Stage → Promote.
- **`@messagefoundry` chat participant** — ask MessageFoundry questions in VS Code's Chat view
  (`@messagefoundry`, with `/explain`, `/transform`, `/router`, `/review`, `/migrate`, `/test`).
  **Provider-agnostic**: it uses
  whichever model you've selected in Chat (e.g. GitHub Copilot — which can run under your org's
  HIPAA BAA — or Claude). The extension never bundles a model or ships keys, and only ever sends the
  model **code + the config graph** — never message bodies / PHI. Requires a Chat provider
  (e.g. the GitHub Copilot Chat extension) to host the Chat view.
- **Scaffold snippets**: `meforinbound`, `meforoutbound`, `meforrouter`, `meforhandler` (and matching
  *MessageFoundry: … Wizard* commands).
- **Insert Element** (*MessageFoundry: Insert Element*, `Ctrl+Alt+I` / `Cmd+Alt+I`, a CodeLens above each
  `@router`/`@handler`/`inbound()`/`outbound()`, and the editor-title MessageFoundry submenu) — a
  quick-pick of ~30 Handler/Router idioms, grouped by category (Field, Format, Transform, Decision,
  Date, Lookup, Send, Raw, Router, …), that drops **real, editable Python** at the cursor: field read/
  set/copy/clear, case conversion/trim/substring/pad, regex replace, numeric compute, `match`/`case`
  decisions, code-set/`db_lookup`/`fhir_lookup` lookups, repetition/segment loops, timestamp conversion/
  stamping/length-of-stay, non-HL7 `msg.json()`/`msg.text` access, `Send`/fan-out/split-and-send, and
  route-by-type/route-to-multiple. The quick-pick is **context-aware**: inside a `@router` def it hides
  idioms that need a Handler-only capability (`Send`, `db_lookup`, `fhir_lookup` all raise on a Router —
  ADR 0010/0043) and shows router-only ones (route-by-type, route-to-multiple); inside a `@handler` def
  it's the reverse; elsewhere it shows everything. Each idiom is also a tab-completion snippet
  (`meforget`, `meforcopy`, `meforcodelookup`, `mefordblookup`, `meforfhirlookup`, `mefordate`,
  `meforstamp`, `meforlos`, `meforregex`, `meforcalc`, `meformatch`, `meforsend`, `meforfanout`,
  `meforsplit`, `meforroutetype`, `meforroutemulti`, …). It's a typing accelerator, not a visual/
  declarative builder — you still read and edit the Python. **Deliberately omitted:** DB *write*
  idioms (insert/update/delete/call a stored proc) — transforms stay pure (message in → message out);
  the only sanctioned live DB access is the read-only `db_lookup` carve-out (ADR 0010).
- **Also in the command palette** — *About / Version*, *Show AI Policy*, *Open Config Folder*,
  *Settings*, *New Connection (Keyboard Wizard)*, *Refresh / Filter / Group Components*, *Toggle
  Element / Flow View*, *New Translation Table*, *Refresh Translation Tables*, *Configure Engine
  Target*, *Set Up an Engine*, *Set Up Python Environment*, and the engine actions (*Sign In* /
  *Sign Out*, *Re-check*, *Show the Engine Log*, *Open the Web Console*, *Copy the Engine Start
  Command*, *Start* / *Stop* / *Restart the Engine*). Row-scoped commands (Edit/Clone Connection,
  the Translation-Table row actions, Show in Wiring Map) are context-menu-only by design.

## Settings

In an untrusted workspace (Restricted Mode), VS Code ignores the workspace's own values for
`configDir`, `serviceConfig`, `messageSetsDir`, `liveStatus.enabled` and `liveStatus.intervalSeconds`,
and uses your user value or the default instead, until you trust the workspace (BACKLOG #5404).

- `messagefoundry.pythonPath` (default `python`) — interpreter used to run the CLI. When left at the
  default, the extension auto-detects a workspace `.venv` (`.venv/Scripts/python.exe` on Windows,
  `.venv/bin/python` elsewhere), so no setup is needed in a typical repo checkout. **Machine-scoped**, so
  a checked-in `.vscode/settings.json` cannot swap in another interpreter. **That interpreter needs
  the toolkit too** for the Steps view and Generate Samples: they run `python -m messagefoundry_toolkit`,
  the separate `messagefoundry-toolkit` distribution (ADR 0201), installed at the engine's own version
  (`pip install "messagefoundry-toolkit==<version>"`, or `pip install -r requirements-dev.txt` in a
  scaffolded config repo). Without it, both say so and name the distribution. In this repository's
  checkout the toolkit imports from the source tree, through the editable install in the
  checkout's own `.venv`, so nothing extra is installed. Every CLI run passes
  `-P -X disable-remote-debug` as serve does, so the working directory is not put on the import
  path: a config module can import its `_`-prefixed siblings, but not a top-level workspace package
  that the interpreter cannot otherwise import. The Test Bench's Debug launch goes through debugpy
  and passes it the same options. It runs a small program in the extension's storage folder, not
  the module. debugpy before 1.8.22 ignores `-P` when it runs a module, and puts the working
  directory on the import path. `-P` does not remove a PYTHONPATH entry. At least one set in the
  environment, or in the env file the Python Debugger loads, still applies to the Debug launch. That
  file is a workspace `.env` by default, or the file `python.envFile` names.
- `messagefoundry.configDir` (default `samples/config`) — config modules directory. This,
  `serviceConfig` and `messageSetsDir` are relative to the workspace folder. A value set in workspace
  settings whose spelling names a path outside the first workspace folder, or on Windows one that
  starts with a device prefix such as `\\?\`, `\??\` or `\\.\`, is not used, nor is a user
  value that is not text: the next value down applies instead, with a warning, in a trusted window
  too. A command that writes or starts something under one of these settings refuses instead, with
  an error naming the setting, rather than act on the value used in its place: at least the alert,
  code set and connection edits, Generate Samples, Promote, Start, Restart, copying the start
  command, New Route, version-control setup and the security editor. A user value does not lift
  that refusal; to use a path elsewhere, remove the workspace value and set the path in user
  settings. Version-control setup writes no commit hook when either folder lies outside the
  workspace, because the hook is committed; it still sets up the rest. Most readers compare the
  spelling only. Writers also check the real path, in a trusted window, and so do at least three
  readers of `serviceConfig` that hand the file to the engine CLI: the alert list, engine trust's
  `cert inventory` and the offline AI policy. None of them runs the CLI on a refused value. The
  alert list and `cert inventory` say so; the offline AI policy then has no CLI answer, so it is
  decided as with no CLI at all, and no notice names the cause. The real-path check refuses a value spelled inside the folder when at least one of these
  holds:
  - a symbolic link or junction on the named path leads out of the folder;
  - the value climbs with `..`;
  - its real path cannot be read;
  - on Windows, a folder or file name on it ends in a dot or a space;
  - on Windows, a folder or file name on it holds a colon, which Windows opens as a stream on
    another entry;
  - on Windows, a folder or file name on it is a device name such as `nul`, `con` or `com1`,
    with or without an extension. Windows can open such a name as the device.

  On a Windows host the same check, in the same places (the writers and those three readers, in a
  trusted window), also judges a value spelled outside the folder, which earlier releases passed
  unchecked. It refuses at least these:
  - a value that starts with a device prefix such as `\\?\`, `\??\` or `\\.\`, at least
    `\\?\C:\Windows`, before the placement below reads anything. Spell the path with its drive
    letter or share instead;
  - a value spelled outside the folder with a server, share, folder or file name on it that ends in
    a dot or a space or holds a colon, or a folder or file name on it that is a device name, with
    or without an extension, at least `C:/Windows.`, `C:/a:b/c`, `C:/Windows/nul` and
    `C:/tools/con.d/cfg.toml`, before the placement below reads anything. Remove the trailing dot,
    space or colon, or rename the folder or file;
  - a value spelled outside the folder whose place cannot be read, at least for a dangling link on
    it, a folder on it that cannot be read for a reason other than its absence, or a workspace
    folder that cannot be read. Make those folders readable, or name a path whose folders can be
    read;
  - a value spelled outside the folder that reaches it by another spelling, when the same path
    spelled from the folder, with any `..` in the value already collapsed, is refused by the list
    above. A `..` in such a value is not refused. A junction onto the folder from outside it and
    the `X$` admin share of the folder's drive on localhost were measured to be placed, with
    standalone Node v24.20.0, not the editor's runtime. Fix it as for that list.

  The refusal names the setting and lists the causes and remedies. To place a value that passes the
  first two checks, the check reads each folder on it, shallowest first, by real path and file id.
  Those reads are synchronous, so on Windows a value on an unreachable share holds the extension
  host while they wait, each time a command runs the check. Earlier releases did not read such a
  value, except one spelled with a non-ASCII case variant of the folder. Measured with standalone
  Node v24.20.0 on Windows 11, for a UNC value on an unreachable server, the check took 21,067 ms,
  an immediate repeat 5 ms, and the earlier release's check 0 ms. Engine trust also runs the check
  when a request to the engine fails certificate verification, in a trusted window, before its own
  rate limit, so failing requests may hold the extension host the same way (read from the code, not
  measured). Off Windows, a value spelled outside the folder is still not judged.

  The fix is a plain folder or file inside the workspace folder. Commands other than New Route and
  the commit hook also take a link's target as an absolute path in user settings, once any
  workspace value for the setting is removed, since a workspace value wins. For a set but
  blank `serviceConfig`, the writers' check and the offline AI policy's read the CLI's own
  fallback, `messagefoundry.toml` in the workspace folder; the alert list and `cert inventory`
  check nothing for a blank value. The check reads the named path only, so a link below it is still followed, such
  as a linked folder under `configDir`. The security editor does not run this check. It makes its
  own: it collapses a `..` rather than refusing it, and it refuses a link anywhere on the named
  path below the workspace folder. On Windows it also refuses a name that ends in a dot or a space, holds a colon, or is a device name.
  The New Route wizard makes its own link check as well.
- `messagefoundry.serviceConfig` (default `messagefoundry.toml`) — the service-settings TOML the engine
  loads; the Alert Wizard and the security editor read/write their sections of it. The security
  editor refuses a workspace-set value outside the workspace folder, and any path inside the folder
  that passes through a link it can detect; set an outside file in user settings. In a window
  opened from a `.code-workspace` file, which chooses the workspace folder, the security editor
  also refuses a path inside that folder, at either scope and the default one included, unless the
  folder lies inside the folder holding the file, as spelled and by real path. Outside such a
  window the workspace folder itself is taken as given, a link included. The alias and name checks
  in the next sentences run on a user-set path outside the workspace folder. They, and the
  `.code-workspace` rule, are the security editor's own: at least connection edits, the Alert
  Wizard's writes and the status bar's Start and Restart pass the value to the CLI without them,
  with only their own link check, which on Windows judges a path outside the folder too (see
  `messagefoundry.configDir` above, which states its refusals, their remedies and its stall on an
  unreachable share), and the other checks this entry describes. On Windows,
  the security editor refuses, before any read, such a path with a folder or file name below its
  root that ends in a dot or a space, holds a colon or is a device name. It also refuses, after
  reading the workspace folder, one with a long-path or device prefix before a drive
  (`\\?\C:\...`, `\\.\C:\...`), which earlier releases accepted as written. One that reaches the
  workspace folder or a folder below it through a junction or a directory symbolic link outside the
  folder (by real path), or a UNC loopback admin share (by file id), gets the same checks on the
  part below the folder; those three were measured on Windows with standalone Node v24.20.0, not
  the editor's Electron runtime. Open limits include at least: other spellings, a subst drive among
  them, are unmeasured and may be accepted as written; where the workspace folder, or a folder on an
  alias's real path, reports no file id, an alias only a file id would place, a UNC alias among
  them, is accepted as written, no looser than before; an alias whose target passes through a link
  the repository holds, at any depth (an alias onto `ws\linked\deeper`, measured), is followed where
  that link leads, unchecked; the name checks skip the path's root, so a UNC server or share name
  is not name-checked, and a one-component long-path or device spelling (`\\?\x.toml`,
  `\\.\cfg.`, measured) is accepted as written with no name check, no looser than before; in a
  `.code-workspace` window, a relative user value that leaves the workspace folder by `..`, or on
  Windows a rooted value with no drive, at least `\x.toml`, `/x.toml`, `\\x.toml`, `\\\x.toml` and
  `//x.toml`, is read against the folder the file chose, or that folder's drive or share root, and
  is accepted as written when it reaches no folder inside; and a link made or a folder renamed
  between the check and the CLI's write is not seen. The rules and the open limits are in the
  `securityConfigTarget` docblock in `src/securityEditorModel.ts`. Connection edits
  are checked against this file, at least its `[egress]` allowlist. Once you set this setting, in
  user or workspace settings (a folder value is ignored), every connection edit passes it, unless
  it is blank (a value that is not used refuses the edit, above), as `--service-config`, whether or not the file exists, so a missing file fails the edit with
  `service config not found` rather than letting it be checked against another file. A blank
  setting leaves the flag off for connection edits, as it does for Start and Restart. A blank
  workspace value still hides a user value, so the default file applies, not the user's. Setting it to the default name, in
  user settings too, counts as set, so a workspace without that file cannot save a connection edit
  until the file exists or the setting is cleared. The flag is left off at least when
  the setting is unset or blank; the engine CLI then reads the workspace's `messagefoundry.toml` if there is
  one, the file this setting's default names, and no file if not. The status bar's Start and
  Restart pass the same value as `--service-config`, and refuse one that names no existing file
  before they start or stop anything. A relative value is read from the workspace folder. A value set to the default name counts too, so in
  a workspace without that file they refuse rather than offer to create a new engine; clear the
  setting to get that offer back.
- `messagefoundry.engineUrl` (default `https://127.0.0.1:8765`) — engine API URL used by
  *Stage → Promote* when no named environments are configured. **Machine-scoped** (a workspace file
  cannot retarget a promote, and with it your credentials, at another host). https by default
  because the engine always serves TLS — see *Trusting the engine's certificate* below.
- `messagefoundry.environments` (default `[]`) — named promote targets `[{ "name": "DEV", "url": … },
  { "name": "PROD", "url": … }]`; an entry may also list `shards` (engine instances), in which case
  promote asks which instance. When set, *Stage → Promote* asks which to target; each engine
  resolves its own environment values. **Machine-scoped**, same reason as `engineUrl`. An entry or
  an engine shard may also set `caFile`, a full path to a PEM to trust for that engine — see
  *Trusting the engine's certificate* below.
- `messagefoundry.messageSetsDir` (default `samples/messages`) — default folder for the Test Bench's
  *Load Message Set* dialog.
- `messagefoundry.sourceControl.autoPrompt` (default `true`) — offer to set up version control +
  commit-time checks when a config project has no git repo yet.
- `messagefoundry.ai.contextCharLimit` (default `8000`) — how much of the active editor's **code** may
  ride along on a `@messagefoundry` chat request (`0` sends only the graph names). Never message bodies.
  A workspace value can only lower the limit your user value, or else the default, sets; one above it
  is ignored, so a repository's settings cannot make the extension send more of your code. To send
  more, raise the user value and remove any lower workspace value.
- `messagefoundry.liveDebug.debounceMs` (default `400`) — debounce before Live Debug re-runs `dryrun`
  after a save.
- `messagefoundry.liveStatus.enabled` (default `false`) / `messagefoundry.liveStatus.intervalSeconds`
  (default `10`, clamped to ≥5) — opt-in live status + count decorations on the Components view rows,
  polled from the engine's `GET /connections`.
- `messagefoundry.revealViewOnStartup` (default `false`) — reveal the MessageFoundry sidebar instead of
  the Explorer when this workspace opens (best set per-workspace).

### Trusting the engine's certificate

The engine always serves TLS. When no certificate chain is configured it mints a self-signed one on
its first run and writes it beside the store database. Nothing trusts that certificate by default, so
the extension asks the engine where it is and verifies against it:

1. It runs `messagefoundry cert inventory --service-config=<your messagefoundry.serviceConfig> --json`,
   which reports the scheme the API bind serves and the certificate it presents.
2. It reads that certificate and uses it as the trust anchor for `messagefoundry.engineUrl`.

**Verification is never disabled.** There is no "trust anyway" option, and the extension never imports
anything into your OS certificate store. If it cannot verify, the request fails and says so.

This happens at startup and again whenever you change `messagefoundry.engineUrl`,
`messagefoundry.environments` or `messagefoundry.serviceConfig`. Every part of it fails soft — with no engine on `PATH`, an untrusted
workspace, or a `serviceConfig` that names nothing, the extension simply trusts nothing extra. A
workspace `serviceConfig` that names a path outside the workspace folder, or a user value that is not
text, is not replaced by another file here: the extension runs no `cert inventory`, trusts no engine
certificate from it, and says so in the MessageFoundry Engine output. The same holds for a value
spelled inside the folder that the real-path check above refuses. A `caFile` pin still applies.

If a request reports that it cannot verify the certificate, check two things: that
`messagefoundry.serviceConfig` names the settings TOML of the engine you are pointing at, and that
that engine has run at least once (it mints its certificate on the first run, not at install).

**Remote engines, and any engine you want to pin.** `messagefoundry.serviceConfig` describes the
engine on this machine only, so it is used only for a loopback `engineUrl`. For any other engine,
set `caFile` on its `messagefoundry.environments` entry (or on one engine shard):

```json
"messagefoundry.environments": [
  { "name": "PROD", "url": "https://prod-host:8765", "caFile": "C:\\pki\\prod-issuing-ca.pem" }
]
```

- `caFile` names the issuing CA's certificate, or the engine's own self-signed certificate, as PEM.
  Requests to that `host:port` then verify against that file **instead of** the default roots. A pin
  applies to every request to that `host:port`, including `messagefoundry.engineUrl` when it names
  the same engine, and it wins over the certificate `messagefoundry.serviceConfig` names.
- It must be a full path (a drive-letter or UNC path on Windows, an absolute path elsewhere); a
  relative or root-relative path is refused, so a workspace can never choose the file. The setting
  is machine-scoped, so a checked-in `.vscode/settings.json` cannot add or change a pin. An engine
  shard without its own `caFile` uses its environment's.
- **A host whose https entry sets any `caFile`, accepted or refused, never falls back to the default
  CAs**, nor to the certificate `messagefoundry.serviceConfig` names. This holds from the moment the
  setting names it, before any file is read. A request to that `host:port` is sent only with a
  certificate read from an accepted `caFile`. Otherwise it is refused before it is sent. Its error
  names the `caFile` in `messagefoundry.environments`. To fix it, correct the `caFile` or remove
  it; where it was refused, remove every refused `caFile` for that `host:port`. An empty `caFile`
  (`""`) or `null` counts as no `caFile`, and so does any entry the extension does not read at all
  (one without a string `name` and `url`), so such an entry pins nothing.
  - **Accepted, not read yet.** While no certificate from the file is held, because it has not been
    read yet or holds no PEM certificate, the refusal tries to read the file again, waiting up to two
    seconds, and if that read succeeds the request is sent once with it. A file slower than that is
    left to a background pass, at most once a minute, with the longer wait a pass allows (see *Every
    wait is bounded*). A certificate already read from the file stays in use when a later read
    fails, as the next sections say.
  - **Refused.** The request's error and the log say why; the status bar only points at the log.
    Nothing is read while the value stays refused, because there is no file to read. Once you
    correct it, the next request reads the new file and is sent with it. At least these are
    refused: a value that is not a string, and a path that is not a full path. An engine shard
    without its own `caFile` inherits a refused one from its environment. A second, different
    `caFile` for a `host:port` an earlier entry pins is refused too, but there the earlier pin stays
    in force and anchors the host.
- The exception is a `caFile` on an `http://` entry, which has no certificate to pin. It is refused
  and claims nothing, so an https engine on the same `host:port` is treated as if it were absent.
- The pin covers the `host:port` exactly as the entry spells it: the same server reached under
  another name or by its IP address is a different host here and is not pinned.
- A refused or unreadable `caFile` is named in the **MessageFoundry Engine** log, and so is an https
  target that has no anchor at all.

**A renewed certificate is followed.** The engine renews its generated certificate at startup, into
the same file. When a request fails verification, the extension re-reads the file its anchor came
from (or a `caFile` it could not read earlier) and, if the certificate changed, retries that request
once against the new one; that retry is made for a GET only, so a POST that failed is not sent
twice. Such a POST fails with a message that says the certificate changed. It does not repeat the
usual advice about `serviceConfig` or `caFile`. Check whether an action already took effect before
you repeat it. The next request uses the new certificate. The file is read without blocking the
editor. A request waits at most two seconds for that read, then fails as it would have. For a
`caFile`, the read then goes on in the background for up to ten more seconds, and a later request
uses the certificate it finds.

Sometimes the loopback `messagefoundry.engineUrl` has no anchor yet, because the engine started
after the window opened. If no https `caFile` covers that `host:port`, a failure asks the engine
again in the background. This happens at most once a minute. A failure that arrives while the
engine is already being asked waits for that answer. If the answer does not fix it, the engine is
asked once more. The failed request is not retried; the status bar picks the certificate up when
the answer arrives.

**A failure that proves nothing keeps the anchor you had.** Each time the extension re-learns its
anchors, it ends each engine one of three ways. A certificate it read replaces the anchor. An engine
loses its anchor when nothing names a certificate for it any more. That includes at least these
cases: you removed or broke its `caFile`; its `caFile` was read whole and holds something that is
not a PEM certificate (DER, for example); you moved `messagefoundry.engineUrl`; the engine reported
no certificate; or no trusted workspace is open to ask the engine. A failure that proves nothing
keeps the anchor in force instead. That covers at least a file that could not be opened or read, was
read too slowly, or was empty or held only the start of a `-----BEGIN CERTIFICATE-----` line (a
file rewritten in place is caught that way for a moment), any file over 512
KB or that is not a regular file, the engine's own certificate file caught mid-renewal, and an
engine command that failed, did not answer, answered in a form this extension does not read, or was
not started. A renewal a failing request followed meanwhile is kept too. A kept `caFile` anchor is
always one read from the file the setting names now. A kept engine certificate is kept only while
`engineUrl` still names that engine and no `caFile` claims it, even when
`messagefoundry.serviceConfig` changed and the engine could not be asked about the new one. Dropping
an anchor for such a failure would put that engine back on the default roots, which trust more than
the anchor did. So a deleted, unreachable or emptied `caFile` does not by itself stop the extension
trusting the certificate it last read from it; to stop trusting it, change or remove the setting.
The log names each anchor it keeps.

**Every wait is bounded.** The engine gets 35 seconds to answer. All the certificate files of one
pass then get 10 seconds together, and a file not read by then counts as a failure that proves
nothing. At most two certificate reads run at once, and a file whose read is still running is not
opened again, so files on an unreachable share hold at most two of the threads the editor's
extensions share. Past its 35 seconds an engine command may still be alive, because a process stuck
on a dead share can outlive its kill. While it is, no second one starts, and a failure that would
ask the engine is held instead. When that command finally exits, the extension re-learns its
anchors once more if a settings change or such a failure arrived meanwhile. Verification stays on
throughout.

**The OS trust store.** Unmeasured. VS Code's `http.systemCertificates` (on by default) is meant to
add the OS store to an extension's https requests. Reading the `@vscode/proxy-agent` 0.45.0 that VS
Code 1.142.0 bundles, it does so only for a request that carries no CA of its own: so a target with
no `caFile` and no local anchor should verify against a CA installed in the OS store, and a pinned
target never consults the OS store. Nobody has yet run this against a real engine.

Where a reverse proxy terminates TLS in front of the engine (`[api].tls_terminated_upstream`), the
engine mints nothing and speaks plaintext behind the proxy. Point `messagefoundry.engineUrl` at the
proxy, or set it to `http://` — the extension reports the disagreement in its **MessageFoundry
Engine** log rather than changing your setting for you.

## When a panel's script does not run

The extension's forms and views are webviews, rendered by the browser engine built into your VS Code
release. Most panels give no warning when their script does not run. What each panel shows in that
case, and which one does check, is stated in
[Browser support: the IDE extension's webviews](../docs/BROWSER-SUPPORT.md#the-ide-extensions-webviews).

## Develop

```bash
cd ide
npm install
npm run compile        # bundle to dist/ (or: npm run watch)
npm run typecheck      # tsc --noEmit
npm run package        # build a VSIX (messagefoundry-<version>.vsix) for `code --install-extension`
npm test               # integration tests: launch a headless VS Code (@vscode/test-electron + mocha)
```

`npm test` downloads a real VS Code build, loads the extension, and asserts it activates and that every
command it contributes is registered and runnable. It needs a machine with **no VS Code already
running** (on Windows a running instance steals the launch args), so it runs on the **Windows `ide`
leg in CI** (`.github/workflows/ci.yml`) rather than in a dev session that has VS Code open.

The runner (`src/test/runTest.ts`) launches the extension host twice: once at the oldest VS Code the
`engines.vscode` field allows, and once at the current stable release. For a quicker local run, set
`MF_IDE_TEST_RUNS` to `floor` or `stable` (or both, comma-separated) to make only those runs.

Then press **F5** ("Run Extension") to launch an Extension Development Host. Open a workspace that
has a `samples/config` (this repo does). The `messagefoundry` CLI must be importable by
`messagefoundry.pythonPath` (e.g. `pip install -e .` in the repo's venv).

To launch the dev host **without changing your current window's folder** (e.g. to keep another VS
Code window open), run from a terminal against the committed workspace file. **Use absolute paths** —
`code` resolves relative arguments unreliably depending on the shell and working directory:

```powershell
# PowerShell, from the repo root (derives absolute paths from the current dir):
code --extensionDevelopmentPath="$PWD\ide" "$PWD\mefor.code-workspace"

# …or spell them out in full:
code --extensionDevelopmentPath="C:\path\to\MessageFoundry\ide" "C:\path\to\MessageFoundry\mefor.code-workspace"
```

```bash
# bash/zsh, from the repo root:
code --extensionDevelopmentPath="$PWD/ide" "$PWD/mefor.code-workspace"
```

`mefor.code-workspace` (repo root) opens the repo as a *workspace* — so it can coexist with a plain
folder window on the same path — and sets Pylance to `basic` type-checking for config authoring.

> Activity-bar icon changes are cached by VS Code; if a new icon doesn't appear, fully **close and
> relaunch** the dev host (a "Reload Window" often isn't enough).

`media/hl7schema.json` is generated by the toolkit:

```bash
python -m messagefoundry_toolkit hl7schema --json > ide/media/hl7schema.json
```
