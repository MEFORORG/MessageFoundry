# Codex reads the current Claude Code tooling

`CLAUDE.md` is the repo authority for both agents. `AGENTS.md` points there.
The skill bodies under `.claude/skills/` are authoritative too. Codex's
`.agents/skills/` entries contain pointers, not copies of those procedures.
Read linked resources relative to the Claude skill's directory.
User-level sources come from `$CLAUDE_CONFIG_DIR/skills` when set, otherwise
`~/.claude/skills`. This follows junctions into `.claude-shared-skills` too.
Repo skill names take precedence over user-level names.
Git ignores `.claude/skills/` but for `e2e-smoke/SKILL.md`, so any other repo skill exists only in the checkout that holds it.
In a linked worktree the bridge also reads the primary checkout's `.claude/skills/`,
found through the git common dir, after the worktree's own and before user-level ones.
Every pointer therefore finds its source at run time through `source-skill`.
A link into that folder would break in every other clone.

## Hooks follow Claude's repo settings

`.codex/config.toml` registers a transport for Codex lifecycle events.
`scripts/codex/bridge.py` reads `.claude/settings.json` on **each event**.
Matching command hooks run from their current source paths, with their arguments
and timeouts. Removing or changing a source handler affects the next call.
The bridge combines context. Among the hooks of one event that complete, it keeps
a `hookSpecificOutput.permissionDecision` of deny over ask or allow, and a
top-level `decision: block` or `continue: false` over later hooks. An
unrecognised or malformed `permissionDecision` is emitted as deny, so it fails
closed and a later allow does not replace it; between two of the same rank the
earlier one is kept, and its reason as below. An explicit `permissionDecision: null`
ranks as absent: it is no decision, and a weaker one beside it stands. A merged
`ask` is passed on as it is. Codex's hook documentation says PreToolUse parses
`ask` but does not support it yet: the hook run fails and the tool call
continues. So an `ask` that wins does not stop the tool on PreToolUse; only a
deny or a block does. On PreToolUse a top-level `decision: block` is also
emitted as a `permissionDecision` deny. A PreToolUse output whose final
decision is deny keeps only `hookEventName`, set to `PreToolUse`,
`permissionDecision`, `permissionDecisionReason` and `additionalContext` in
`hookSpecificOutput`, and only `systemMessage`, `decision` and `reason` beside
it. Its `permissionDecisionReason` is always non-blank text. On every event a
null or blank reason is no reason, and so is a non-text one except on
PreToolUse, where it is a malformed output. No reason never replaces one,
and a recognised decision that outranks an earlier one carries its own reason or
none, never the earlier one's. An unrecognised one that outranks an earlier one
carries a fixed reason, never its own, since it may have meant allow; on a tie
an unrecognised one's reason is never carried. On a tie a later recognised
deny's reason replaces an earlier deny's only when that one had none or the
bridge's own, so it can replace that fixed reason. A final PreToolUse deny left with no
reason gets a fixed one. Codex's hook documentation accepts `updatedInput` only with allow, and
reports `continue`, `stopReason` and `suppressOutput` on PreToolUse as a failed
run that lets the tool run, so a losing hook's field does not undo the deny.
A `continue: false` with no deny is passed on, and so fails open there.
PermissionRequest's `hookSpecificOutput.decision` is ranked by its
`behavior`: deny over a malformed or unknown decision, which is passed on as it
is, and either over allow, so a later allow never replaces an earlier deny.
Between two of the same rank the later decision is kept whole. For how the other
`hookSpecificOutput` keys merge, see `merge_output` in `scripts/codex/bridge.py`.
The known gap below covers a fault.

Codex calls shell hooks `Bash`, including PowerShell commands. The bridge also
matches Claude's `PowerShell` name. Patch calls match `apply_patch`, `Edit`, and
`Write`. A future hook that needs Claude-specific input fields still needs an
adapter; alias matching alone cannot translate an edit payload.

New event types appear as unmapped at startup. Unsupported handler types and
failed commands report errors. The bridge does not silently claim they ran.
A failed SessionStart hook, exit 2 included, is reported in `systemMessage` and
the other hooks' context is kept, as in Claude Code. So is a malformed
SessionStart hook list, matcher group or hook entry, a hook timeout that is not
a positive finite number, and hook output the bridge cannot merge, at least a
message or context that is not text and a `hookSpecificOutput` that is not an
object. A wrongly typed field the bridge can merge is passed on, but for a non-text
`permissionDecisionReason`, which is dropped. On PreToolUse
these deny the tool call, as below; on other events they still fail the event.

On PreToolUse, a fault the bridge catches fails closed. At least malformed or
unreadable settings, a missing session id, a malformed hook entry, a hook that
exits non-zero other than 2, cannot start or times out, JSON hook output the
bridge cannot use or re-serialise, a non-finite number included, and an
internal error in dispatch end in a deny on exit 0. Stdout that is not JSON is
not a fault there: the bridge writes it to stderr and ignores it, as Codex
ignores plain text on PreToolUse, so a deny printed after a stray line is lost. Codex's hook documentation names exit 0 with a `hookSpecificOutput`
`permissionDecision` of `deny` as a way to deny a tool call. The deny carries
only `hookEventName`, `permissionDecision` and a fixed
`permissionDecisionReason` naming the fault's class, never a raw value; the
detail goes to stderr. What earlier hooks returned is dropped, and later hooks
of the event do not run. The bridge tells a fault's class from the step it was
in and the exception it raised, so the class is a best reading, not a proof.

Elsewhere the bridge does not fail closed on a fault; this is a known gap. At
least these end the bridge or its launcher with a non-zero exit, and no deny or
block output, which the registered line delivers to Codex as 1: a hook that
exits non-zero other than 2, or times out, on any event but SessionStart and
PreToolUse, and, on any event, PreToolUse included, a payload the bridge cannot
parse, one that parses but is not an object with a `hook_event_name`, or a
missing `.venv`. The bridge then prints none of the event's output,
so what earlier hooks returned, a deny included, is lost, and later hooks of
the event do not run. How Codex handles that 1 is not measured here. The
assumed behaviour is that Codex treats an exit other than 0 or 2 as a
non-blocking error, so the event is not blocked: such a PreToolUse fault lets
the tool run, a PostToolUse fault loses the event's feedback, and an event with
no tool, such as Stop or UserPromptSubmit, proceeds.
On PreToolUse, a hook's deliberate exit 2 is a deny on exit 0, whose
`permissionDecisionReason` is what the hook wrote to stderr, stripped, or a
fixed reason when it wrote nothing; what earlier hooks returned is dropped. On
any other event but SessionStart, it leaves the registered
line as 2 when it is run directly, because `invoke.ps1` ends its process with 2 for it.
Whether Codex's own launcher keeps that 2 is unverified; an outer
`pwsh -Command` shell would report it as 1.

On Windows a timeout kills the hook's process tree; a descendant that escaped
it gets a short drain and is then left behind.
A command-only hook runs in the shell its `shell` key names: `bash` (Git Bash on
Windows, never the WSL launcher) or `powershell`. The search from `git.exe`'s
directory never looks in a drive root, so a Git installed at one, such as a
portable Git unpacked to `E:\`, is found only through
`CLAUDE_CODE_GIT_BASH_PATH` or a `bash` on `PATH`. With no `shell`, it uses
PowerShell on Windows and `sh` elsewhere. Structured `command` and `args` avoid
shell parsing. Codex's documentation does not say which shell runs a hook command.
Codex stops the bridge at the event's timeout in `.codex/config.toml`, so every
hook of one event shares that budget, less a margin; a longer hook timeout is
cut to what remains.

Only repo settings are imported. Claude's user settings, local settings, account
credentials, permission grants, plugins, and status line remain Claude-owned.
Codex retains its own sandbox and approval rules. Claude permission patterns are
not a Codex enforcement layer. The restrictions in `CLAUDE.md` still govern work.

## Start a Codex session

1. Open this checkout, or a worktree carrying these changes, in Codex.
2. Trust the project and review its hooks when Codex prompts.
3. Run `pwsh -NoProfile -File scripts/codex/invoke.ps1 doctor` to check source paths.

Use this worktree's `.venv` and the current setup instructions in
`docs/WORKTREES.md`. The launcher uses `.venv/Scripts/python.exe` on Windows and
`.venv/bin/python` elsewhere. It does not install packages or change Python.
The sandbox may require approval to launch the base Python installation.

Hook trust is a Codex setting. Writing the repo config does not grant trust or
prove that a running session loaded it. Start a new session after setup.
See the [official hook documentation](https://learn.chatgpt.com/docs/hooks).

## Run the existing scripts

Use the existing scripts directly for development checks. Read their current
arguments and gates in `CLAUDE.md`, `pyproject.toml`, `.pre-commit-config.yaml`,
and `docs/WORKTREES.md`. The adapter does not replace those commands or gates.

For seat declarations and other identity-sensitive scripts, use the transport:

```powershell
pwsh -NoProfile -File scripts/codex/invoke.ps1 run scripts/coord/seat.ps1 -Declare -Seat special -Goal "The owner's assigned task"
```

The transport uses `CODEX_THREAD_ID`. If that variable is absent, pass
`--session-id <id-from-the-startup-hook>` after `run`. It never guesses a session
from Claude's files. An absent identity is an error.

The shared seat writer prefixes Codex record IDs with `codex-`. Codex role markers
and role-card copies live under `.codex/sessions/<encoded-session-id>/`.
Seat records live under `<git-common-dir>/mefor-coord/codex-seats/`, separate
from Claude's `seats/` inventory. The writer's logic still comes from `seat.ps1`.
Claude keeps its `.claude/` paths. Compaction recovery separates their records.
The bridge sets its compatibility environment only for child processes.

Claude account usage and Claude process discovery do not measure Codex.
Use native Codex usage and task tools for those questions. A Codex seat record
does not prove that Claude's fleet process scanner can track its liveness.
Do not use Claude's account-switch or pool-epoch commands for a Codex account.

## Keep pointers current

Run `pwsh -NoProfile -File scripts/codex/invoke.ps1 sync-skills` after adding or
renaming Claude skills. This refreshes discovery metadata and pointer files.
Add `--include-user-skills` to include user-level skills such as `seat`.
It leaves unrelated Codex skills alone and reports removed source skills.
Existing pointers read current skill bodies whenever invoked.
The one-time `sync-skills --migrate-copies` option replaces old copied skills and
backs them up under `.codex/migration-backup/`. Normal refreshes never use it.

When a skill asks for the current session's title or transcript, use native Codex
task tools and `CODEX_THREAD_ID`. Do not substitute Claude's files. If Codex cannot
resolve a required identity, report the missing fact instead of choosing a seat.

For `seat`, keep the current source's roster, question, and readback procedure.
In Codex, `$seat` is the explicit invocation of the source's `/seat` skill.
Translate `AskUserQuestion` to Codex's user-input tool. The source's marker step
targets the directory returned by `scripts/codex/invoke.ps1 state-dir`, never
`.claude/seat.local.txt`. Create that directory when needed. The shared declaration
writer also writes the Codex marker when called through the transport.
Run the source's card-injection command through `invoke.ps1 run` too.
Use `--session-id` with `state-dir` when `CODEX_THREAD_ID` is absent.

Source changes that alter a hook's payload contract require adapter tests.
Run `tests/test_codex_bridge.py` with the existing seat, role-card, and compaction
tests before claiming compatibility. Do not replace Claude source procedures
with a second Codex implementation.
