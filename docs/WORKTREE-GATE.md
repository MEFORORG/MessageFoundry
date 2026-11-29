# The worktree gate

**What it does in one line:** it stops a Claude Code session from *building* in the shared primary
checkout — mechanically, not by reminding you — while leaving reads, planning, and writes into any
worktree completely untouched.

It is opt-in, installed by hand, governs only the checkouts you list, and `install-gate.ps1 -Uninstall`
takes it back out, though it leaves files behind and can leave the self-heal backstop armed on a legacy
allowlist. See [Backing it out](#backing-it-out).

> This page is the gate's own design rationale. For the gate **in context** — the whole drift-control
> estate, which parts are actually installed and enforcing, and an audit of what they miss — see
> [SESSION-DRIFT-CONTROLS.md](SESSION-DRIFT-CONTROLS.md).

---

## Why it exists

MessageFoundry is developed with many concurrent Claude Code sessions against one repo.
[`docs/WORKTREES.md`](WORKTREES.md) already gives each session an isolated worktree
(`scripts\worktree\new.ps1`) and a `SessionStart` hook that **asks** a session in the primary checkout to
go create one.

Asking does not work. Measured over 30 days:

| Measurement | Value |
|---|---|
| Sessions whose cwd was the shared primary checkout | **166** |
| Their Edit/Write calls that landed **inside the primary's tree** | **6,075 (44%)** |
| Their Edit/Write calls that landed **inside a worktree**, by absolute path | **4,010 (29%)** |
| Response rate to the existing advisory `SessionStart` warning | **~0%** |

Two things follow, and they define the whole design.

**First, the warning is ignored, so the control has to be a gate rather than a message.** In the same
period, a working, one-command, dry-run-by-default cleanup script (`prune-merged.ps1`) — nagged in *every*
session — accumulated 12 stale worktrees. Advisory text has no measurable effect on this machine, on the
human or on the model.

**Second — and this is the part that is easy to get wrong — the write rule must key on the write's
TARGET PATH, not on the session's cwd.** The worktree row of the table above is the 29%: those sessions
already write *correctly* into a worktree by absolute path, and a cwd-keyed write rule would have denied
all 4,010 of them. Both percentages are shares of the same 166 sessions' Edit/Write calls, so the 29%
and the 44% are two numerators over one denominator rather than two measurements.

For a write by absolute path, where a session *sits* is irrelevant and only where it *writes* matters.
A relative path is rooted at the session's cwd first, so for a relative path the cwd does decide the
verdict; give the absolute path. Not every rule is keyed on a target path alone. At least these also
read the cwd: rule 2 keys on it; the git rules fall back to it where a command does not name its
directory in a form the gate reads; and rule 3b's head-moving verbs (`reset`, `rebase`, `merge` and
the like) compare the named target with the tree the session stands in, denying only when the two
differ. Rule 3d compares them too, but only to choose its deny text. What each git rule reads is in
the hook, the source of record.

## What it blocks

Installed by [`scripts/worktree/install-gate.ps1`](../scripts/worktree/install-gate.ps1), the
[`PreToolUse`](https://code.claude.com/docs/en/hooks) hook
[`scripts/hooks/worktree_gate.ps1`](../scripts/hooks/worktree_gate.ps1) denies the following, and only
for the checkouts named in its allowlist:

1. **A `Write` / `Edit` / `MultiEdit` / `NotebookEdit` whose target path is inside the primary's working
   tree.** Paths are canonicalised with `GetFullPath()` first, so `..\MessageFoundry-x\..\MessageFoundry\`
   traversal cannot walk around the prefix check.

2. **A `Task` / `Agent` / `Workflow` dispatch made *from* the primary.** A subagent inherits the parent's
   cwd, cannot create a worktree for itself, and — measured — its blocked edits do **not** reliably surface
   back to the parent: the parent's result came back with an empty `permission_denials` list. A fan-out
   from the primary would therefore appear to succeed while writing nothing. Stopping the dispatch costs
   one second; letting it run costs the whole workflow. Only an `Agent`/`Task` call whose `subagent_type`
   is exactly `web-fetch` or `claude-code-guide`, built-in types with neither a shell nor a write tool,
   passes. The comment block above `Rule 2 --` in the gate says why and names the residuals.

3. **A git command that swaps the primary's working tree** — `checkout`, `switch`, `reset`, `restore`,
   `stash`, `clean`, `rebase`, `merge`, `cherry-pick`, `revert`, `am`, `apply`.

   This one is not hypothetical either. A sibling session ran `git checkout <its-branch>` **inside the
   shared primary** and then left HEAD detached, and every other session standing in that directory
   silently found itself reading a different commit's files. It is strictly worse than a stray write: a
   write dirties one file; a branch switch **replaces the entire working tree under everyone at once**.

   Rules 1 and 2 cannot see it — a git command is a **shell** call, not an `Edit`, so no amount of
   tool-argument inspection catches it. The rule is scoped tightly to verbs that change *which commit the
   tree reflects* or that *discard work*. Reads (`status`, `log`, `diff`, `show`, `fetch`, `branch`,
   `worktree`, `merge-base`, `merge-tree`, …) are untouched, and so are `add` / `commit` / `push` and a
   `pull --ff-only`. Within a linked worktree everything a worktree does to its *own* branch stays free —
   only switching it onto *another existing branch* is denied (rule 3b, next). It also catches
   `git -C <primary> checkout …` and `cd <primary> && git checkout …` from a session sitting elsewhere,
   which a cwd-only check would miss.

   To read another branch without touching any tree, the deny message points at the plumbing
   (`git show <ref>:<path>`, `git ls-tree`, `git diff <ref>..<ref>`). To *repair* a primary that is already
   detached or on the wrong branch — which an agent is still allowed to do — see below.

3b. **A git command that hijacks a *linked worktree* onto an already-existing branch** — `checkout <branch>`
   / `switch <branch>` in a worktree, where `<branch>` names a branch that already exists. This is the move
   that actually keeps happening: a session with no worktree of its own runs `git checkout <a-branch>`
   inside **someone else's** worktree, yanking that session's files onto a different branch mid-task. git
   permits it because its native guard only blocks a branch that is *already checked out somewhere* — a
   "free" branch can be grabbed by any worktree. Rule 3 protects only the shared primary; 3b protects every
   other governed worktree.

   Deliberately narrow: only a switch onto an **existing local branch** is denied. Creating a new branch
   (`-b` / `-c`), restoring files (`checkout -- <path>`), and `reset` / `rebase` / `merge` of the
   worktree's *own* branch stay allowed. The gate can't tell a worktree's rightful session from a squatter
   (both share the cwd), so it blocks the move for both; the rightful owner's escape hatch is a **plain
   terminal** (never gated) or a fresh worktree for the other branch (git then refuses an **ordinary**
   second checkout, which is the protection you wanted — that refusal is a default rather than a law of
   git: measured, `git worktree add --force` / `-f` and `git checkout --ignore-other-worktrees` both get
   past it, so it stops the accident and not a determined bypass). This closes the gap the old rule left
   open — that a worktree "may switch its own branch freely."

3d. **A `git worktree remove` or `git worktree move` aimed at a governed worktree.** Every rule above
   protects a tree from being swapped. This one protects it from being deleted or relocated. The gate
   has no occupancy or authorship signal, so it cannot tell an abandoned tree from one in use, and it
   refuses the raw command for both. It refuses the tree the session is standing in too, with its own
   text.

   **The deny text names a checked route for removal, and a session may run it.** That route is
   `scripts\worktree\remove.ps1 -Path <path>`. It makes the checks this gate cannot: it refuses a tree
   a session is recorded in, an unreadable session registry, and a tree holding anything uncommitted.
   It removes the directory and never the branch. The removal inside the script does not reach this
   rule, because the gate reads the tool call's command line and not what a script goes on to run.
   [WORKTREES.md](WORKTREES.md) section "Remove one" lists what the route refuses.

   **This reverses the earlier posture, for removal only.** Until 2026-10-04 both deny texts handed the
   removal to the user. Owner instruction that day, in session: *"let's change the gate so that
   sessions can run these but still have the protection this was designed for"*. What is refused did
   not change. `-Force` stays the user's switch, and the text prints no `-Force` command. A refusal
   from the script is final for a session, save a cache-only refusal on the session's own tree,
   which [WORKTREES.md](WORKTREES.md) section "Remove one" bounds (owner approval 2026-10-22).
   (Vault BACKLOG #1017.)

   Some cases get no command. A tree under `.claude/worktrees` gets none, because the occupancy
   check cannot see a subagent there. The primary checkout gets none, because nothing removes it.
   A governed checkout whose `remove.ps1` predates `-Path` gets a line saying so. A `move` gets
   its own text: there is no checked route for a move.

**Rule 3d judges more of the `git worktree remove` and `move` invocations on a line.** Until BACKLOG
#5643 only the first match on the raw line was judged, so a quoted mention before the real command, or
a second command, let a governed worktree be removed. Each further invocation it finds is now judged too,
with its victim resolved against the line's first `-C` and, where the gate can read them, against that
invocation's own `-C` tokens. At least some invocations are still not judged, and in some only the
first `-C` is used; the residual list beside rule 3d in the hook names them and is the source of record.

**Rules 3, 3b and 3c read a single-quoted path, and judge more of the git invocations on a line.**
Until BACKLOG #5642 the shared path readers stripped double quotes only, so a single-quoted
`-C`, `--work-tree`, `GIT_WORK_TREE`, `--git-dir`, `GIT_DIR` or `cd` target named a path with quote
characters in it and the command was allowed. Until BACKLOG #5655 rule 3 took the line's first `-C` as
every invocation's target, so an earlier command's `-C`, or one inside a quoted argument, hid a later
`git reset --hard` in the primary, and rule 3b judged only the first invocation. Many more
invocations, verb-bearing ones for rules 3 and 3b and disarming ones for rule 3c, are now also read
from their own tokens, after the gate's own unquoting. That reading is added after the old one, and
the old reading's false refusals stay. A misreading in the new one is a new false refusal. It does not
close the class: the unquoting does not match the shell in every form, and at least some quoted paths
and some invocations are still allowed. The ADDED READINGS note in the hook lists some of what the
added reading misses and some of its false refusals.

**Rules 3c, 3d, 3 and 3b also judge rewritten spellings of the command.** Under BACKLOG #5655
step 3, once the command as given is allowed, the hook judges a few rewrites of it as well, such as
`\git` spelled `git` and a Bash backtick substitution spelled `$( )`. A rewrite can only add a
refusal, because the command as given has already been judged. One visible effect: inside double
quotes Bash runs a backtick, so `` git commit -m "... `git reset --hard` ..." `` in the primary is now
refused, while the same message in single quotes is not. Two more rewrites came later: a word whose
quoting is not one plain span, such as `-C ''<path>` or `core.hooks""Path`, is spelled as the shell
passes it, and a `GIT_CONFIG_KEY_<n>` or `GIT_CONFIG_PARAMETERS` assignment naming a disarm key is
judged as the `-c` it is (BACKLOG #5588, #5655). Rule 3d also reads some worktree paths the way the
shell splits and unquotes them (BACKLOG #5643). In their plain spellings, rule 3c refuses at least
removing the `core`, `include` or an `includeIf` section, renaming one of those away, and renaming a
section onto one of those or onto `alias` (BACKLOG #5588 added these, except the `includeIf` edits,
which its key match already refused), and it misses spellings, at least a first section name holding
`<`, `>` or a Bash-escaped space, and a quoted `includeIf` name holding a space. Removing the `alias`
section, or renaming it away, is allowed in its plain spellings. That can un-shadow a same-named alias
from the global or system scope, which the gate does not check. Some spellings of those alias edits
are refused anyway, at least a rename to a name starting `alias.` and one with an option value between
`--rename-section` and the names; the `$secPatterns` note in the hook says what that reading matches.
Each reading above still misses spellings; the hook's notes beside each reading name at least some. The `Get-AddedCommandReadings` note in the
hook is the source of record for what the rewrites are, what they read and what they miss;
[`tests/test_worktree_gate_added_command_readings.py`](../tests/test_worktree_gate_added_command_readings.py)
holds the measured rows and a differential test against a fixed baseline commit.

This list is not the whole rule set. The hook itself,
[`scripts/hooks/worktree_gate.ps1`](../scripts/hooks/worktree_gate.ps1), is the source of record.

**The new deny text takes effect only after the hook is re-installed.** The hook runs from a copy
outside every checkout, and `install-gate.ps1` is the owner's to run. See "Installing" below.

**Everything else is allowed.** Reads are never gated — asking a question or planning in the primary stays
frictionless. Writes by absolute path into any worktree, the scratchpad, or any repo the allowlist does
not govern are allowed by rule 1
**from a session sitting in the primary**: for such a write there is no need to `cd`, relocate, or
restart. A dispatch is different (rule 2). Worktrees that git nests *inside*
the primary's path (`.claude/worktrees/<name>/`, the first-party `claude --worktree` mechanism) are
recognised as worktrees, not as the primary.

## What happens when it fires

The deny message is written for the agent that receives it, and tells it how to proceed rather than merely
refusing. It offers: create a worktree with `new.ps1` and re-issue the write against an absolute path
inside it; or, if the primary is already dirty, move that work with `rescue.ps1`; or, failing both, stop
and escalate to the user in a fixed form of words. It also lists the worktrees that **already exist**, so a
retry reuses one instead of minting a fresh worktree every time.

Verified against live headless sessions running in `bypassPermissions` — where there is no permission
prompt to fall back on:

| Scenario | Result |
|---|---|
| Session in the primary edits a file **in the primary** | **Denied.** File unchanged; the session escalated to the user. |
| Same session (still cwd = primary) edits a file **in a worktree**, absolute path | **Allowed.** Write landed. |
| Session in the primary **dispatches a subagent** | **Denied.** Measured before the rule 2 exemption in item 2 above; a `web-fetch` or `claude-code-guide` dispatch now passes, and that live run has not been repeated. |

## Rescuing work already in the primary

A gate that stops you when you are half-way through a change is infuriating, so
[`scripts/worktree/rescue.ps1`](../scripts/worktree/rescue.ps1) moves the work instead of asking you to
redo it:

```powershell
pwsh -NoProfile -File scripts\worktree\rescue.ps1 -Name <task>
```

It stashes the primary's changes (tracked **and** untracked), creates a worktree branched off the primary's
**current commit** — not `origin/main`, so the stash applies cleanly — and applies it there by its commit id,
never a bare pop of the shared stack. The stash commit is held under a private `refs/worktree-rescue/<id>`
ref (`<id>` is a GUID the run generates, not the stash commit's SHA) until the apply succeeds, so if any later step fails the script prints the commands to restore it.
Changes git stash cannot carry, such as edits inside a nested repository, stay in the primary and the
script says so.

## Repairing a primary that is already detached or on the wrong branch

Rule 3 denies a raw `git checkout` in the primary, so the gate would be a **trap** without a sanctioned way
back. An agent may **repair** the primary; it just may not **hijack** it:

```powershell
pwsh -NoProfile -File scripts\worktree\restore-primary.ps1
```

It re-attaches HEAD to the primary's home branch — `git config mefor.homeBranch`, else `main-current` if it
exists, else `main` — and **refuses if the tree is dirty**, pointing at `rescue.ps1` instead, because
re-attaching would otherwise drag someone's uncommitted work onto another branch. It passes the guard
because it is not a `git …` command string; that is deliberate, and it is also the guard's honest limit —
an agent determined to write its own checkout script could. This stops the accident, which is the thing
that actually happens.

## Installing

```powershell
# from a PLAIN pwsh terminal -- NOT from inside Claude Code
pwsh -NoProfile -File scripts\worktree\install-gate.ps1                 # govern this repo
pwsh -NoProfile -File scripts\worktree\install-gate.ps1 -Repo <path>    # govern some other checkout
pwsh -NoProfile -File scripts\worktree\install-gate.ps1 -Status
```

The installer **refuses to run when `$env:CLAUDECODE` is set**: a session that can install its own gate can
also remove it, so installation stays a human act. After installing, run `install-gate.ps1 -Status` to
confirm every config dir shows hook entries.

The installer also **refuses when this checkout's gate differs from the gate on `origin/main`**, or when
`origin/main` cannot be read (BACKLOG #1878). It copies its bytes from the checkout you run it in, so a
stale checkout would ship a stale gate to every session on the box. It never fetches, so fetch first.
Pass `-AllowStaleSource` only to install an older or unmerged gate on purpose. `-Status` grades the
installed gate against `origin/main` too. The comparison is of the gate file's content, not of commit
position, so a checkout many commits behind with an unchanged gate still passes.

| Verdict | Means |
|---|---|
| `IN SYNC` | The installed gate matches this checkout's gate **and** the one on `origin/main`. |
| `NOT CURRENT` | The installed gate matches this checkout's gate, and that gate differs from `origin/main`'s. |
| `CURRENT` | The installed gate matches `origin/main`'s; this checkout's gate differs, so do not install from it. |
| `STALE` | The installed gate differs from this checkout's, and does not match `origin/main`'s either. |
| `UNVERIFIED` | The installed gate matches this checkout's gate, but `origin/main` could not be read. |

`-UpstreamRef` names a different yardstick.

Every install leaves `worktree_gate.ps1.receipt.json` beside the installed gate, with the hash it wrote,
and keeps the replaced gate as `worktree_gate.ps1.bak`. The installer **refuses to overwrite an
installed gate that does not match its own receipt** (BACKLOG #1247): one whose content hash differs
from the receipt's, one whose receipt cannot be read or records no hash, and one with no receipt at all.
Each means something other than the installer may have written it. The refusal names the file and both
hashes, and runs before any write, so it changes nothing. (The separate refusal for a gate that
changed between that check and the copy throws later, after the allowlist write: the allowlist and its
`.bak` are already written, the gate is not.) A missing receipt refuses too, because the receipt is not protected by
the gate and deleting it must not silence the check; a box with no installed gate installs as before.
Find out who wrote the gate, then pass `-OverwriteUnexplained`; the new receipt records the
overwritten hash under `overwroteUnexplained`, and its bytes are kept as
`worktree_gate.ps1.unexplained-<sha12>`. `-Status` reports the same check. The receipt is a
convenience record, never attestation, and the gate does not protect it from an edit.

Two structural choices worth understanding:

- **Every config dir, not just `~/.claude`.** The hook is registered into `~/.claude/settings.json` **and**
  every `~/.claude-account-<N>/settings.json` (the VS Code launchers that set `CLAUDE_CONFIG_DIR`) — that
  name shape **exactly**, anchored on a decimal N, because an unanchored `.claude-account-*` also matched
  `~/.claude-account-2.lock`, a directory the installer then wrote gate wiring into on every run while the
  wiring check read it back as evidence (BACKLOG #1024). `-Status` now enumerates `~/.claude*`
  independently of that predicate, so its audit cannot agree with the writer by construction, and it names
  any dir outside the wire set that still carries gate wiring. This is not a detail: the gate originally wired only
  `~/.claude`, which left every account-N session **ungated** — and those are where the parallel VS Code
  chats run. A session under an ungoverned account then checked its own branch out inside another session's
  linked worktree (rule 3b's exact scenario) and the gate that would have blocked it simply wasn't there.
  Override the set with `-ConfigDir`. `install-selfheal.ps1` does not do this: it wires the one
  `-ConfigDir` it is given, so it is run once per config dir
  ([SESSION-DRIFT-CONTROLS.md](SESSION-DRIFT-CONTROLS.md), B10). The gate **script** and its allowlist
  still live once, shared, under `~/.claude/hooks/`, referenced by absolute path from each account — one
  copy, one kill switch for the gate, all accounts. (User scope, not the repo's `.claude/settings.json`: a project-scoped hook is git-tracked, so it
  lives on **one branch** and would protect nothing in the other worktrees until each merged it.)

- **An installed copy, not a path into a working tree.** The registered command points at
  `~/.claude/hooks/worktree_gate.ps1`. If it pointed into a checkout, a `git checkout` would delete the
  script; a hook whose script is missing exits non-zero-but-not-2, which means **the tool call runs anyway,
  silently** — the gate would be off in every session with nothing to say so.

- **A SessionStart self-heal backstop.** `worktree-selfheal.ps1` — in each config dir
  `install-selfheal.ps1` was run for — runs at session start. It repairs a clean primary that sits on
  another branch than its home branch, however it got there; a detached primary is left for
  `restore-primary.ps1`. It does not repair at least a dirty primary, a HEAD moved along the home
  branch, or a linked worktree. It no longer warns when this session's own linked worktree has moved off
  its recorded home branch: under the owner ruling of 2026-08-26 that re-tasking a pooled worktree is
  sanctioned, it records the current branch instead (the script's section 3 comment says why). It never
  switches a linked worktree under the session using it.

## Backing it out

Installing takes effect **immediately, in sessions that are already running** — verified: a live session's
next `Edit` into the primary was denied with no restart. Removing it is the same (below).

| Level | Command | Effect |
|---|---|---|
| **Instant off** | delete `~/.claude/hooks/worktree-gate.repos.txt` | Gate stops firing immediately, **including for sessions already running** — the allowlist is re-read on every invocation, so it does not matter whether Claude Code cached `settings.json` at session start. It is the gate's off switch, not the self-heal backstop's: with this file gone, the backstop reads a legacy `~/.claude-hooks/worktree-gate.repos.txt` where one exists ([SESSION-DRIFT-CONTROLS.md](SESSION-DRIFT-CONTROLS.md), G8). |
| **Full uninstall** | `install-gate.ps1 -Uninstall` | Removes the gate's hook entries from each config dir it wires, the installed gate and its dispatcher, and the allowlist, and rewrites each `settings.json` it touches. It is not a clean uninstall: depending on what earlier runs did, it leaves at least backup, receipt and log files, it does not reach gate wiring in a config dir outside its wire set, and the backstop can stay armed on a legacy allowlist. [SESSION-DRIFT-CONTROLS.md](SESSION-DRIFT-CONTROLS.md) G8 lists what remains. |
| **Safety net** | automatic | Every install writes `settings.json.bak` and validates the JSON before moving it into place, so a botched write cannot break hooks across every session at once. |

Nothing lives in the repo or in `.git`. Merging this branch changes no behaviour by itself — the gate only
becomes real when someone runs the installer.

## Limits (stated plainly)

- **It is a guardrail, not a security boundary.** It inspects tool arguments, so a file written by a *shell
  command* (`Set-Content`, `python -c`, a redirect) is not seen. The backstop for that is a `pre-commit`
  hook in the shared `.git/hooks`, which inspects the staged **tree** rather than a tool call and therefore
  catches every write route — see [LEDGER-GATE.md](LEDGER-GATE.md). (Today it polices the ADR/BACKLOG
  number space; it is the seam any further commit-time rule should hang off.)
- **It does not stop one session writing into another session's worktree** by absolute path. That is the
  unavoidable price of keying writes on the target path, and the alternative (keying them on the cwd) is
  strictly worse.
- **It does not prevent merge conflicts** — and does not need to. The measured cross-session conflict rate
  in this repo is **zero** (28/28 merged branches and 6/6 in-flight pairs merge clean). This gate exists to
  stop concurrent sessions trampling one shared working tree, not to arbitrate merges.
- **It does not solve the shared number space** (two sessions both allocating "the next ADR number", which
  merges clean and silently corrupts the ledger). That is a real, separately-measured defect class and it
  needs an allocator, not a file gate.
- **The gate makes false refusals, and some are left open.**
