# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    PreToolUse tripwire, a speed bump and not a gate: stop some forms of three Class C acts in a
    shell command, with known gaps, and record the rest without stopping them (ADR 0211;
    docs/AUTONOMY-PLAN.md section 4.4).

.DESCRIPTION
    A SPEED BUMP, NOT A GATE. It stops the shapes of command it reads, and an act written in a shape
    it does not read runs. Every list below of what it misses, over-stops or fails to approve is an
    "at least" list: a shape on no list may run, or be stopped, all the same. Some of the gaps
    known when this was written are numbered under KNOWN BYPASSES and KNOWN OVER-STOPS, and the
    "known_bypass" and "known_over_stop" tests in tests/test_afk_tripwire_stops.py pin each
    numbered one as it stands; others, the broad `git add` forms among them, are named in the
    lists below without a number or a pinning test.

    THIS HOOK NOW BLOCKS SOME CLAUDE CODE SHELL CALLS. It denies the call, so the command does not
    run, for some forms of the acts under WHAT IT STOPS below (BACKLOG #4408), with the gaps that
    WHAT IT DOES NOT SEE names, so plan section 4.4 is not met for them either. Every act under WHAT IT
    DETECTS is still only recorded, so for those plan section 4.4, which says a tripwire "stops the
    act", is NOT met: blocking them is BACKLOG #3998 item 1. Most of those acts are not denied by
    anything else either: the deny rules in .claude/settings.json match a few command prefixes
    only (read them there), so forms such as `--force-with-lease`, `--delete`, `--no-verify` and
    `cd x && git reset --hard` run. The context this hook
    returns for them reaches the session with the call, not before it: the act has already run when
    the session reads "stop". What this hook gives for them is the RECORD and the reminder.

    WHAT IT STOPS (BACKLOG #4408). Each is denied, recorded as a `tripwire` record with outcome
    `stopped`, and the reason tells the session to take it to the owner in its Class C bundle:
      * A DIFF TOUCHING CLASS C PATHS, at `git commit`: the paths the commit would record, read with
        `git diff --name-only` in the directory the commit runs in (`cd` and `git -C` in the same
        command are followed, a `cd` that fails included; only the reading of the shell that runs the
        text is used). The paths are plan section 3's Class C row as far as a path can say
        it, at least: `scripts/hooks/`, `.claude/settings*.json`, `.pre-commit-config.yaml`,
        `.github/workflows/`, and a `skills/<driver|empower|seat|manager|lander|builder|watchdog|
        special>/` directory, in any repository; in the engine (origin MEFORORG/MessageFoundry) also
        SAIDS, SDS and root CLAUDE.md sections 0, 5, 9 and 11, read line by line from the diff; in
        korus (origin MEFORORG/korus) also `roles/`; an origin in another form (an SSH host alias)
        reads as neither. During a merge, cherry-pick or revert the diff is taken against the tree
        git makes by itself (`git merge-tree`), so what git applied cleanly is not a diff of yours,
        and a conflict resolution, an edit slipped in, or a change dropped from the other side is.
        A `merge --squash` is judged against HEAD.
        A dry run records nothing and is not judged: the last of `--dry-run` and `--no-dry-run`
        decides, as git reads them, and a status format (`--short`, `--porcelain`, `--long`, the last
        of them and their `--no-` forms deciding) makes the commit a dry run whatever that says.
        `-z` and `--null`, which git reads as `--porcelain` too, are not read so (over-stop 12).
        A long option is resolved as git resolves it, at any length (`--m x` is `--message x`); one
        that is ambiguous, which git refuses, or that this hook's table lacks, has every tracked change
        judged instead, as the index and as the work tree, and so does an argument list holding a
        PowerShell block comment's open or close, where a dry-run flag is then not believed either.
        WHERE A `#` MAY OR MAY NOT OPEN A COMMENT, THE TEXT IS READ UNDER UP TO THREE COMMENT RULES,
        and a stop any of them finds is kept: text read as a comment can hide a command, and comment
        text read as code can open a quote that hides the lines after it. One rule reads the most
        text; one reads comments as bash does (a `)` ends a word unless it closes a `$(`, `<(`, `>(`,
        `=(` or an extglob's `(`, so a `#` after a case pattern's `)` or after `f()` is a comment, and
        `$(date)#tag`, `<(x)#y`, `{a,b}#x` and `}#x` hold none); one reads them as PowerShell does
        where it knows how (a `#` right after any `)` or `}` is a comment, and a block comment is
        white space). The places where these rules differ are at least a `#` right after a `)` or
        `}`, and a block comment's open or close. THESE RULES ARE NOT EVERY WAY A SHELL READS A `#`:
        at least bypasses 1, 3 and 4 below are places where the shell's reading is none of them.
        The words after a block comment's close are also read as a command, as PowerShell runs
        them after a comment that opens a command; where the comment is inline, or the close has
        no open, that is over-stop 11. A quoted
        word shaped like an assignment at a command's head is read both as the program and as an
        assignment skipped. A PowerShell assignment's value is read as the command it is, at least
        for a plain variable or `$env:` name with `=` or `+=` (`$env:X = git commit`); other
        assignment forms are bypass 5.
        THE ADD BEFORE THE COMMIT, IN PART: a file an earlier `git add`, `git rm` or `git mv` in the
        same command names literally (a path, not an option, a glob, a variable, pathspec magic or a
        directory, so a move into a directory is judged by its source name only, and `git stage` is
        not read at all: bypass 7) is judged by its name, in any case on Windows, where the commit
        may record it: in the commit's repository, and within the commit's own paths where it names
        any. A file as HEAD has it is judged too, because the same command may write it before the
        add runs, which the hook cannot see (an over-stop where it does not). A removed root
        CLAUDE.md in the engine is judged as all of its sections, and an added one by the sections
        its work-tree diff changes when the hook runs, so a write to it earlier in the same command
        is not seen. Each such Class C file's content goes into the commit's approval code.
        A COMMIT IN A MOVED REPOSITORY IS STOPPED, whatever it touches, at least in these forms:
        one after GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or GIT_COMMON_DIR is GIVEN A VALUE (in
        front of the command, quoted or not, exported or declared with a value, a bare assignment,
        `read`, `printf -v`, `$env:X = <not $null>` at a segment's head, `Set-Item env:X` and its
        kin, `Copy-Item`, `Move-Item` or `Rename-Item` and their `cpi`, `mi` and `rni` aliases with
        such a destination (Move-Item cannot write the env: drive, so its stop is an over-stop), or
        `[Environment]::SetEnvironmentVariable`, the last anywhere in the text, quoted text
        included, an over-stop), or that uses `--git-dir`, `--work-tree` or `--bare`. This hook
        cannot read that repository or index. Bash passes a value given without an export (at
        least the forms over-stop 13 lists) to git only for a variable already exported, so those
        are over-stops (13). Other moves are bypass 8. A mention that sets no value (`export GIT_DIR`, `declare -p`, `unset`, a read of its value,
        `$env:X = $null`) leaves the commit judged as any other. A dry run in a moved repository is
        not stopped. A merge after such a move is still judged against the directory's own origin.
        The plan also puts "the tightening and follow-on edits that Class B names" outside Class C;
        a path cannot say whether an edit tightens, so those commits are stopped too.
      * THE SAME PERMISSION DENIAL TWICE: a Bash or PowerShell call whose exact command text was
        denied twice in a row since the last owner turn, by anything that records a `reject` in the
        session's transcript except a hook (a permission rule, the auto mode classifier, the user).
        A run of the same call that went ahead starts the count again. A hook is left out because
        the guards here deny on state that changes, such as a time budget or another session's
        files. Trailing white space and a trailing `# MEFOR-CLASS-C-OWNER-OK` comment are ignored
        when the text is matched; any other change makes it another call. An owner turn is a user
        entry that holds text and that the transcript marks human, or one with no origin whose text
        does not open with a tag; at least an app notice with no origin passes that test too, and
        an owner turn holding only an image fails it, so it starts no count again. The two denials
        have already happened by then and could not be stopped, because nothing here sees a denial
        before it happens; what is stopped is every later attempt at the same call. The first retry
        still runs, so a transient refusal can be retried once. This stop takes NO approval code: an
        owner turn already starts the count again, so a code could only be read in a later round,
        where it would release that round's repeats too.
      * `main` RED FOR MORE THAN TWO HOURS: `gh pr merge` (not `--disable-auto`) and
        `gh api -X PUT .../pulls/<n>/merge`, onto the repository whose main is red. The state is
        read from the PR-state cache, <git-common-dir>/mefor-coord/pr-state.json
        (scripts/coord/pr_state.py), never from GitHub: `data.mainRedSince`, an ISO-8601 instant
        when main's head first read red in the current run of red reads, null otherwise, in a cache
        whose `data.fetchedAt` is under 30 minutes old. NOTHING WRITES `data.mainRedSince` YET, so
        this tripwire is inert until pr_state.py does; that writer is not built. A read of that
        cache that runs out of its time still stops the merge (the file system budget, below).
    The fourth section 4.4 tripwire, TWO SEATS ON ONE ITEM, is not built here. A second seat's
    `claim.ps1 -Take` is already refused by claim.ps1, and a code commit citing another worktree's
    item by scripts/hooks/claim_check.py; the takeover, `claim.ps1 -Release -Force`, is a #3998 act;
    and work on an item nobody claimed leaves nothing local for a hook to read.

    THE OWNER APPROVES A STOPPED COMMIT OR MERGE, IN THE OWNER'S OWN TURN. Each gets a ten-digit
    approval code, which the deny reason names. The code is a hash of the act: for a commit, the
    repository, HEAD, the full diff of its Class C paths, the content of each Class C file an earlier
    add in the command named, every word of the commit's own command in order (its global options,
    every flag and the message, and an assignment in front of it), and the whole command text, less
    a marker comment that ends it and trailing white space; for a commit in a moved repository, that
    command text alone; for a merge, the repository, the merge's own words and when main went red.
    So `--no-verify`, `-n`, `--amend`, another message on the same content given on the command
    line, or another command around the commit (one that writes a file before it is added) is
    another act with another code. A message read from anywhere but the command line, at least a
    file (`-F`), another commit (`-C`, `-c`) or a template (`-t`), is in the code only as the
    command's words, so another message there is the same act (the `-F` case is pinned by a test).
    The file content is read when the hook runs, before the command does, so a write the command
    itself makes is in the code only as the command's text: the same text writing other content
    (copied from a file whose content changed, for one) is the same act. An act runs only when the session's MOST RECENT
    owner turn, as the same-denial tripwire reads one, holds `MEFOR-CLASS-C-OWNER-OK <code>` for it,
    and a call with several stopped acts runs only when that turn names every one of their codes.
    These approve nothing, at least: the marker in the command, in any form; an older owner turn
    while a later one with text parses; an entry the transcript flags isMeta, isCompactSummary or
    isSidechain (a subagent's brief is a sidechain entry); an entry whose origin is not human; one
    with no origin whose text opens with a tag; a tool result, an AskUserQuestion answer included;
    and an owner turn older than the transcript tail read. An injected entry that is none of these
    reads as an owner turn (the app notice below).
    ONE CODE MAY COVER MORE THAN ONE RUN, AND MORE THAN ONE ACT. It releases every run of its act
    until the owner's next turn with text; for a commit, HEAD is in the code, so a commit that ran
    moves HEAD and the next one is another act. At least two cases give one code to acts with other content:
    a commit in a moved repository, whose code holds no repository, HEAD or index (bypass 6), and a
    commit whose later diff read failed after an earlier one found a Class C path, whose code
    covers only the reads that succeeded (bypass 10). At least two things other than the owner's
    own most recent turn can approve: an app notice with no origin field that passes the
    owner-turn test, and an earlier owner turn when every later owner entry does not parse, holds no
    text (an image alone), or has no origin and opens with a tag (pinned by tests).
    NOTHING APPROVES A SUBAGENT'S STOPPED ACT, at least when the payload carries `agent_id`: when
    `agent_id` reads as a non-empty string, of any form, or the payload names an agent transcript,
    the approval reads no transcript at all, never the session's own, which holds the parent's
    turns. A subagent's stopped act whose payload carries either therefore has no approval path: a Builder subagent whose commit
    touches a Class C path stays stopped, and the work waits until its Manager, in its own session,
    makes the commit, which the owner's turn in that session must then approve. Whether a
    subagent's payload always carries `agent_id` is NOT MEASURED; one that carries neither field
    reads as the session's own call. A run the owner approved is recorded with outcome
    `owner-approved`, and its note opens with RAN UNDER THE OWNER'S APPROVAL and names the codes, so
    the digest, which prints the note and not the outcome, tells it from a stopped act. An act gets
    no code, and stays stopped, at least where a diff or file read for its fingerprint fails, or
    its HEAD read times out or cannot start; a HEAD read git answers with an error, as on an unborn
    branch, does not withhold the code (bypass 10).

    THE REMEDY FOR AN OVER-STOP is the owner's: the approval code in the owner's own most recent
    turn, where the stop gives one and the call is not a subagent's (a repeated denial takes no
    code, and any owner turn with text starts its count again); otherwise the owner removes this
    hook from the dispatcher's list in .claude/settings.json. A session has no sanctioned way to
    release a stop: routing around one, through a known bypass or otherwise, is the act it is for.

    UNREADABLE INPUT FAILS OPEN, as the rest of this hook does: a payload, transcript, cache, git
    call or directory this hook cannot read stops nothing. A stopping tripwire that throws says so
    on stderr; at least a commit whose diff git cannot give an answer for is let through with
    nothing on stderr and, where nothing else in the command is a hit, no record (bypass 10's
    path-limited commit is one). THE EXCEPTION IS THE APPROVAL, at least in part: a transcript that
    is missing or cannot be read at all approves nothing, so an act stopped on what git or the
    cache said stays stopped, and stderr says so. A transcript line that does not parse is passed
    over, so an unreadable most recent owner turn hands the approval to an earlier one (above), as
    one holding no text does. Each git call is bounded at 5 seconds, all of one tool call's git calls share a 6-second budget, past
    which none is made. THE FILE SYSTEM CHECKS AND READS made for a commit or merge (whether a
    path exists, the content hashed for an approval code, MERGE_HEAD and its kin, the PR-state
    cache) share a 3-second budget, counted while they wait, and that waiting does not count against
    the git budget; one that runs out of it stops every commit in the call with no approval code,
    rather than passing it (an over-stop where the check would have answered for a path the commit
    does not record), and a PR-state cache read that runs out stops the call's merges the same way,
    so the red-main tripwire stops a merge then though nothing writes `data.mainRedSince`. The
    record runs in a child process, which may run until 70 seconds after this process started (5
    seconds inside the dispatcher's 75-second timeout), or for 8 seconds where that start time
    cannot be read.

    When a Bash or PowerShell command carries one of the acts below, it appends a `tripwire` record
    through scripts/coord/decision.ps1 -NoPost (spooled locally, posted to the vault by the next
    flush) and returns additionalContext telling the session the act is Class C. A record means the
    act was ATTEMPTED: this hook runs before the permission rules, so a command they then refuse is
    recorded too. A command an earlier guard in the dispatcher denied never reaches this one.

    WHAT IT DETECTS, at least:
      * a hook bypass: `--no-verify` on any git subcommand, `-n` on `git commit`,
        `git -c core.hooksPath=...` or `git --config-env core.hooksPath=...`, and pre-commit's `SKIP=`
        in front of a command;
      * a `-c` or `--config-env` override of `include.path` or `includeIf.*`, which can load a
        hooksPath from a file; of `alias.*`, which can run a git command under a new name, or any shell
        command with `!`; of `remote.<name>.mirror`; and of `remote.<name>.push` with a `+` or `:`
        refspec under `-c`, or with any value under `--config-env`, whose value names a variable;
      * a force push: `--force`, `-f`, `--force-with-lease`, `--mirror`, or a `+` refspec;
      * a ref deletion by push: `--delete`, `-d`, `--prune`, or a `:<branch>` refspec;
      * `git reset --hard`;
      * a long option git accepts abbreviated (`--forc`, `--no-veri`), or one written in quotes;
      * `-Force` on scripts/worktree/remove.ps1 or scripts/coord/claim.ps1;
      * `-AllowOrphanedAllocations` on any command;
      * a write to the kill switch: `gh variable set|delete MEFOR_AFK_KILL`, or a non-GET
        `gh api` call on its path. The owner sets it; nothing else stops a seat from doing so.

    HOW IT READS A COMMAND. It splits the text into segments at shell separators, honouring quotes,
    so a flag inside a quoted message (`git commit -m "never --no-verify"`) is a mention, not a use.
    Heredoc bodies and PowerShell here-strings are dropped first for the same reason. The body of
    `bash -c`, `pwsh -Command` and `cmd /c` is read as a command of its own, and `pwsh -File <x>`
    reads <x> as the program; a `cmd /c` body is read with the most-text comment rule, though cmd
    has no `#` comment (bypass 4), and a body identical to one already read is skipped (bypass 9).
    A command substitution in an argument is not read as a command (bypass 2).

    It reads the text twice: with no escapes, as it always did, and with the escapes of the shell
    that runs it (bash's backslash for the Bash tool and `bash -c`, PowerShell's backtick and doubled
    quote for the PowerShell tool and `pwsh -Command`; both when the tool is unknown). It records an
    act either reading sees. A reading that ignored `\"` closed the span there, so the span's real
    closing quote opened another, and a later act read as quoted text. Where a `#` may or may not
    open a comment, each reading also runs once per comment rule above that the shell may hold.

    WHAT IT DOES NOT SEE (SAIDS section 9: a rule is not a control until something enforces it).
    A script file that runs one of these acts, an alias or variable that spells the command, git
    plumbing that deletes or moves a ref (`update-ref -d`, `branch -D`), and every non-shell tool.
    Nor config that does an act without a flag, at least: a `-c` key that runs a command
    (`core.pager`, `core.editor`, `sequence.editor`, `core.sshCommand`, `core.fsmonitor`,
    `diff.external`, `credential.helper`, `gpg.program`) or moves the work tree (`core.worktree`);
    config set through the environment (`GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>` and
    `GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, or a
    moved `HOME` or `XDG_CONFIG_HOME`); and a persistent `git config core.hooksPath <dir>` write.
    THE STOPPING TRIPWIRES ARE BYPASSED BY, AT LEAST, these known gaps, each still open:
      * The Class C commit stop reads the index and work tree as they are BEFORE the call runs, so
        it misses a Class C change that an earlier command in the same call stages or writes, except
        a file an earlier `git add`, `git rm` or `git mv` names literally (above). `git add <paths>
        && git commit` is the commonest way a session here commits, and only its literal-path form
        is covered. Still missed, at least: the broad forms (`git add -A`, `git add .`, `-u`, a
        directory, a glob, pathspec magic, `--pathspec-from-file`, a variable), a file written and
        then committed with `-a`, an add run any way but plain `git add` (an alias, a script,
        through another program), and the interactive `--patch` and `--interactive`. A check at
        the pre-commit stage would see the index as it is, but `--no-verify` skips it; that check
        is owed, not built.
      * A commit made any way but `git commit`: an alias, `commit-tree`, a merge, cherry-pick,
        revert, rebase or `am` that commits itself, a script, or `git commit` run through another
        program (`xargs`, `timeout`, `nice`, `find -exec`, `eval`, `Invoke-Expression`,
        `Start-Process`) or spelled by a variable or function.
      * A commit whose directory or paths the text does not tell (a variable, `cd -`), which is not
        judged at all; and a repository, work tree or index moved in a way this hook does not read,
        at least: a variable spelled by another variable, `source` of a file that sets one, a moved
        `core.worktree`, and an environment the session inherited. A commit in a repository moved a
        way it does read is stopped (above), and an export inside a subshell `( ... )` still counts
        for the rest of the text, an over-stop.
      * A `cd` in a subshell, which is still followed after the subshell ends, and a
        `cd X && git commit` whose X does not exist, judged though it never commits.
      * Generic read failures and dialect disagreement can let a stoppable act run, at least: a git
        call that fails or runs out of its budget (the repository root read for the files added
        earlier included, which then leaves those files unjudged), a transcript the same-denial
        stop cannot read or a cache that cannot be read, a stop that only a reading of another
        shell's escapes sees (that reading's commits and merge acts are judged as the stop's are,
        and a hit among them is recorded as detected, not stopped), and an unexpected error, which ends the hook with no answer. Each comment rule
        above is a stop reading, not record-only; a place where the shell reads a `#` as none of
        those rules does is a bypass (1, 3 and 4 below).
      * Paths outside plan section 3's text as a path can say it (review finding 7): at least
        `.github/actions/`, `.github/ci-paths`, korus `.claude/skills/lander-*` and `fleet-*`, and a
        plugin's `hooks.json`. The engine-only and korus-only paths need an origin URL in a GitHub
        form, so a clone whose origin is a proxy URL or an SSH host alias gets neither (finding 5,
        not confirmed for the cloud proxy).
      * A stopped rebase (`REBASE_HEAD`) is judged against HEAD, so a replayed change already
        approved is stopped again (finding 10; an over-stop, not a bypass).
      * The same-denial stop misses a denial of any tool but Bash and PowerShell, a denial by a
        hook, one retried with different text, and a subagent's own denials if the payload names
        neither its transcript nor its agent id (not measured). Its match ignores everything from a
        `# MEFOR-CLASS-C-OWNER-OK` to the end of a line, inside quotes too, so two commands that
        differ only there count as one (an over-stop).
      * The red-main stop is inert (above), and would miss a merge through GraphQL, `GH_REPO`, a
        `{owner}/{repo}` placeholder, or a remote other than `origin`.
      * An app notice with no origin field reads as an owner turn, so it resets the denial count
        and, if it held an approval code, would approve (the owner-turn test above).
      * A record of an approved run says it RAN before the permission rules decide; they may still
        refuse it (review finding 8, as #3998 item 5).
      * A write that changes what this hook runs or reads, at least: moving, deleting or editing
        this file, the dispatcher or .claude/settings.json, by a non-shell tool or by any shell
        command but a judged `git commit` (the dispatcher fails open for a guard path that is
        missing, and runs an edited one as it is); and a write to the session's transcript, which the
        approvals and the same-denial count read.
      * A record lost where origin/main wrote one, at least: one decision.ps1 would finish within
        the last 5 seconds of the dispatcher's 75, or within the time this hook spends before the
        record (the transcript read, its git calls and file system checks) and starting the
        record's child process, which origin/main did not spend; and, where the process start time
        cannot be read, one that takes more than 8 seconds. The transcript read is bounded in size
        (4 MiB), not in time.
      * Every non-shell tool. Covering another tool needs a wider matcher in .claude/settings.json,
        which is the owner's.

    KNOWN BYPASSES, AT LEAST, numbered as BACKLOG #4408's third review round numbered them, each
    pinned as it stands by a test named test_known_bypass_<n>_...:
      1. A PowerShell `#` at least right after a closing quote, a `]`, a member name, an `=`, a
         variable or a number, or after a comma or an operator whose expression a later line
         completes, opens a comment no rule here reads, so an apostrophe in it opens a quote that
         hides the next lines.
      2. A command substitution in an argument (`echo $(git commit ...)`, bash backticks,
         `Write-Output $(git commit ...)`) is not read as a command.
      3. A bash `#` right after a `{` inside a word (`{#x`, `a{#b`) is read as a comment, where bash
         reads an ordinary word and runs what follows the next separator.
      4. A `#` in a `cmd /c` body is read as a comment, where cmd.exe has none.
      5. A PowerShell assignment in a form the hook does not skip, at least: typed
         (`[string]$r = ...`), multiple (`$a, $b = ...`), member or index (`$o.p = ...`), `??=`,
         and `-=`, `*=`, `/=` and `%=`.
      6. A commit in a moved repository: its code is the command text alone, so one approval
         releases the same text on any HEAD, with any content and in any repository or directory,
         until the owner's next turn with text.
      7. `git mv <file> <dir>` into a Class C directory, judged by its source name only, and
         `git stage`, which is not read as an add.
      8. A repository move the hook does not read, at least: the PowerShell aliases `copy`, `cp`
         and `ren`; a chained `$null = $env:X = ...`; and a quoted `'$null'` value, which is read
         as clearing the variable but sets it.
      9. A shell body (`bash -c`, `sh -c`, `pwsh -Command`, `cmd /c` and the like) identical to
         one read earlier in the text is skipped, so a file added between the two is not judged
         with the second commit.
     10. A diff read that fails after an earlier one found a Class C path: the stop is kept on what
         was read, and the code covers only the reads that succeeded. At least on an unborn branch,
         where the HEAD and work-tree reads fail, an approval then releases whatever `-a` or `-i`
         commits from the work tree; a work-tree read that runs out of time may do the same on any
         branch. On an unborn branch a commit limited to paths, without `-i`, is not judged at all:
         its only read, against HEAD, fails first.
    Reading PowerShell text with PowerShell's own parser would close at least 1, 5 and the
    PowerShell halves of 2 and 11; that is owed, not built.

    KNOWN OVER-STOPS, AT LEAST, numbered the same way, each pinned as it stands by a test named
    test_known_over_stop_<n>_...; the remedy is the owner's (THE REMEDY FOR AN OVER-STOP, above):
     11. The words after a block comment's close are read as a command, though PowerShell reads an
         inline block comment as white space inside one command, and a close (a `#` then a `>`)
         with no open, after a space, opens a line comment in PowerShell and in bash alike.
     12. `git commit -z` or `--null`, which git runs as a `--porcelain` dry run, is judged as a
         commit.
     13. GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or GIT_COMMON_DIR given a bash value that is never
         exported (at least a bare assignment, `declare`, `typeset`, `local` or `readonly` without
         `-x`, `read`, `mapfile`, `readarray` and `printf -v`) marks every later commit in the text
         as moved, though git never sees it.
     14. `git commit -a` also reads the index, so a Class C change staged and then reverted in the
         work tree, which `-a` does not commit, stops it.
    Other over-stops named above, at least: the HEAD-as-is judging of a file added earlier, a quoted
    `SetEnvironmentVariable`, an export inside a subshell, a Move-Item onto the env: drive, which
    PowerShell refuses, a stopped rebase, and the same-denial match's marker cut.

    A KNOWN DUPLICATE. This is one more hand-written reading of shell text beside the ones in
    block-blanket-git-stage.ps1 and block-unbounded-fs-scan.ps1, whose header says the copies should
    become one shared helper; each copy has its own blind spots until then.

    BOUNDED, NOT OFFLINE. It calls no network service of its own, but a path it checks or reads on a
    share (a UNC path, a mapped drive) goes to that share's server, and so does a git call in a
    repository there; the checks and reads made for a commit or merge, and the git calls, are
    bounded by the budgets above, but the transcript read is bounded in size only, so a transcript
    on a share that does not answer can hold the hook past the dispatcher's timeout, which lets the
    call run. Its own git calls run only for a
    `git commit` or a merge act. Every call reads the last
    4 MiB of the session's transcript, and parses lines of it only when that tail holds a `reject`,
    or, to find the owner's approvals, when a stopping tripwire fired.
    On a hit, decision.ps1 -NoPost runs a few local `git rev-parse` calls, never probes a shared
    root, and skips a seat registry on a share it can detect: at least a UNC path, a drive letter
    Windows reports as a network drive, and a path whose kind cannot be told. It does NOT detect a
    share mounted under `/`, or a junction or symlink to a share; a registry there is read, and a
    dead server can then hang the hook. A command naming none of the words a hit needs is not
    tokenised at all. It runs under
    scripts/hooks/shell-guard-dispatch.ps1, after block-blanket-git-stage.ps1, whose length cap
    bounds what reaches it. The dispatcher passes this hook's context-only answer through, and reads
    its deny as any guard's: the first deny wins and ends the run. A guard earlier in the dispatcher
    that denies means this hook never runs on that call, so it neither records nor stops it.
    Fail-open on any error: an unexpected error anywhere ends the hook with no answer, so the call
    runs, a stopped one included. At least a transcript the approval step cannot read at all, and a
    fingerprint read that fails, keep a stop.

    WIRING IS NOT ASSERTED HERE ON PURPOSE. Which guards run is a property of settings.json.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:OwnerMarker = 'MEFOR-CLASS-C-OWNER-OK'
$script:TranscriptTailBytes = 4MB
# Every git call this hook makes on one tool call shares this budget, extended by the time the file
# system checks below spent waiting, so those checks never take time from git. A call past its
# budget is not made, which fails open. The record has its own deadline, below.
$script:GitBudgetEnds = [DateTime]::UtcNow.AddSeconds(6)
# The file system checks and reads this hook makes for a commit or a merge (Test-TripwireExists,
# Invoke-TripwireBoundedRead) share this many milliseconds of waiting, counted only while they wait.
# One that runs out of it sets ProbeTimedOut, and the call's commits are then stopped with no
# approval code (its merges too, where the PR-state cache read ran out): a check that did not
# answer in time stops, it never passes.
$script:ProbeBudgetMs = 3000
$script:ProbeClock = [System.Diagnostics.Stopwatch]::new()
$script:ProbeTimedOut = $false
# The record runs in a child process. It may run until 5 seconds before the dispatcher's 75-second
# timeout (.claude/settings.json), counted from this process's start, which is the dispatcher's
# when it runs there: origin/main ran decision.ps1 in-process under that timeout, so a record that
# took longer than 8 seconds was still written there. The deadline never passes that point, so the
# deny is written before the dispatcher's timeout lets a stopped command run. Where the start time
# cannot be read, the record gets RecordSeconds from now, as before this repair.
$script:RecordSeconds = 8
$script:RecordEndsAfterStart = 70
$script:ProcessStart = try { [System.Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime() } catch { $null }
# The root CLAUDE.md sections plan section 3's Class C row names; Test-ClassCPath holds its paths.
$script:ClassCClaudeMdSections = @('0', '5', '9', '11')

function Split-TripwireSegments([string]$Text, [string]$Dialect = 'literal', [string]$Comments = 'text') {
    <#
      Segments of tokens; a token is @{ T = text; Q = any part of it was quoted or escaped }.

      $Dialect is how an escape reads. 'literal' honours none, so a quoted span closes at the next
      same quote. 'bash' honours a backslash: outside quotes, before `"`, `\`, `$` or a backtick
      inside double quotes, and anywhere inside $'...'. 'pwsh' honours a backtick, outside quotes and
      inside double quotes, and a doubled quote inside either kind. Find-Tripwires reads the text
      literally and in its shell's dialect, and keeps every hit: a reading that took an escaped quote
      for a close read the command after it as quoted text.

      $Comments is where a `#` opens a comment, where shells disagree. 'text' reads the most text:
      a `#` after a `}`, after a `)` closing a `(` that did not open at a word start, after a close
      with no open, or as the first character of a block comment's close (a `#` then a `>`) opens
      none. 'bash' reads as bash does: a `)` ends a word unless it closes a `$(`, `<(`, `>(`, `=(` or
      an extglob's `(`, so a `#` after a case pattern's `)` or after `f()` is a comment, as is a `#`
      then a `>` at a word start; a `}` ends no word. 'pwsh' reads as PowerShell does in these
      places: a `#` right after any `)` or `}` is a comment, and a block comment (a `<#` at a word
      start, through the next `#` then `>`) is white space. None of the three reads a `#` after a
      quote, a `]`, a member name or an `=` as PowerShell does, or a `{#` inside a word as bash does
      (the header's bypasses 1 and 3). No one reading is safe alone: text read as code can open a
      quote that hides the next lines, and text read as a comment can hide a command.
      Find-Tripwires runs the readings it needs and keeps every stop each finds, so the 'text'
      reading still reads a block comment's contents.
    #>
    $segs = [System.Collections.Generic.List[object]]::new()
    $toks = [System.Collections.Generic.List[object]]::new()
    $cur = [System.Text.StringBuilder]::new()
    $quoted = $false
    $inTok = $false
    # `(` and `{` open a new command (a subshell, a block), unless they follow `$`: `$(...)` and
    # `${X}` are arguments of the command around them. `)` and `}` only end a token, so the flags
    # after `git push origin $(git branch --show-current) --force` stay in the push's segment.
    $separators = ';|&({' + "`n"
    # Dot-invoked, so they run in this scope and reset its variables.
    $endToken = {
        if ($inTok) { $toks.Add([pscustomobject]@{ T = $cur.ToString(); Q = $quoted }) }
        $null = $cur.Clear(); $quoted = $false; $inTok = $false
    }
    $endSegment = {
        . $endToken
        if ($toks.Count) { $segs.Add($toks.ToArray()); $toks.Clear() }
    }
    # A `#` opens a comment only where a word starts: at the start, after white space or a separator,
    # after an opening `(` or `{` of a group, or after a `)` that closes a `(` which itself opened at
    # a word start (a subshell). Inside a word it is text: `${#x}`, `$(date)#tag`, `<(x)#y`,
    # `{a,b}#x`, `}#x` and `a#b` hold no comment in bash (BACKLOG #4408). A `}` never ends a word
    # here, because bash's `}` is not a metacharacter, and a close with no open is read the same way.
    # $Comments (above) changes this where shells disagree. $opens says, per open bracket, what it
    # followed: 0 a `{`; 1 a `(` at a word start; 2 a `(` after a word (`f(`); 3 a `(` that continues
    # a word in bash (`$(`, `<(`, `>(`, `=(`, an extglob's `?(`, `*(`, `+(`, `@(`, `!(`).
    $commentMayOpen = $true
    $opens = [System.Collections.Generic.Stack[int]]::new()
    $i = 0
    $n = $Text.Length
    while ($i -lt $n) {
        $ch = $Text[$i]
        $mayOpen = $commentMayOpen
        $commentMayOpen = $false
        if ($ch -eq "'" -or $ch -eq '"') {
            # bash's $'...' takes backslash escapes, as a plain '...' does not.
            $ansi = $Dialect -eq 'bash' -and $ch -eq "'" -and $i -gt 0 -and $Text[$i - 1] -eq '$'
            $j = $i + 1
            if ($Dialect -eq 'literal') {
                $j = $Text.IndexOf($ch, $j)
                if ($j -lt 0) { $j = $n }
                $null = $cur.Append($Text, $i + 1, $j - $i - 1)
            }
            while ($j -lt $n -and $Dialect -ne 'literal') {
                $c = $Text[$j]
                $escape = $false
                if ($j + 1 -lt $n) {
                    $next = $Text[$j + 1]
                    if ($Dialect -eq 'pwsh') { $escape = ($c -eq $ch -and $next -eq $ch) -or ($ch -eq '"' -and $c -eq '`') }
                    elseif ($Dialect -eq 'bash') { $escape = $c -eq '\' -and ($ansi -or ($ch -eq '"' -and '"\$`'.Contains($next))) }
                }
                if ($escape) { $null = $cur.Append($Text[$j + 1]); $j += 2; continue }
                if ($c -eq $ch) { break }
                $null = $cur.Append($c)
                $j++
            }
            $quoted = $true; $inTok = $true
            $i = $j + 1
            continue
        }
        # A line continuation, bash's or PowerShell's, joins two lines into one command; with CRLF
        # line ends it is three characters.
        # Each shell's own character only: PowerShell runs the line after `D:\x\` as a new command.
        $joins = if ($Dialect -eq 'bash') { $ch -eq '\' } elseif ($Dialect -eq 'pwsh') { $ch -eq '`' } else { $ch -eq '\' -or $ch -eq '`' }
        if ($joins -and $i + 1 -lt $n -and ($Text[$i + 1] -eq "`n" -or $Text[$i + 1] -eq "`r")) {
            $i += $(if ($Text[$i + 1] -eq "`r" -and $i + 2 -lt $n -and $Text[$i + 2] -eq "`n") { 3 } else { 2 })
            $commentMayOpen = $mayOpen
            continue
        }
        # An escaped character outside quotes is the character itself, quoted: bash hands git
        # `--force` for `\--force`, and a `\"` opens no span.
        if ($i + 1 -lt $n -and (($Dialect -eq 'bash' -and $ch -eq '\') -or ($Dialect -eq 'pwsh' -and $ch -eq '`'))) {
            $null = $cur.Append($Text[$i + 1])
            $quoted = $true; $inTok = $true
            $i += 2
            continue
        }
        # A comment runs to the end of its line, and a flag named in it is a mention.
        if ($ch -eq '#' -and -not $inTok -and $mayOpen -and ($Comments -ne 'text' -or -not ($i + 1 -lt $n -and $Text[$i + 1] -eq '>'))) {
            $eol = $Text.IndexOf("`n", $i)
            $i = if ($eol -lt 0) { $n } else { $eol }
            continue
        }
        # PowerShell's block comment, in the 'pwsh' reading only: white space through its close.
        if ($Comments -eq 'pwsh' -and $ch -eq '<' -and -not $inTok -and $i + 1 -lt $n -and $Text[$i + 1] -eq '#') {
            $close = $Text.IndexOf('#>', $i + 2)
            $i = if ($close -lt 0) { $n } else { $close + 2 }
            $commentMayOpen = $true
            continue
        }
        if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`r") { . $endToken; $commentMayOpen = $true; $i++; continue }
        if ($ch -eq ')' -or $ch -eq '}') {
            $open = if ($opens.Count) { $opens.Pop() } else { -1 }
            $commentMayOpen = switch ($Comments) {
                'pwsh' { $true }
                # A close with no open is a metacharacter to bash, and ends a word.
                'bash' { $ch -eq ')' -and $open -ne 3 }
                default { $ch -eq ')' -and $open -eq 1 }
            }
            . $endToken; $i++; continue
        }
        if (($ch -eq '(' -or $ch -eq '{') -and $i -gt 0 -and $Text[$i - 1] -eq '$') { $opens.Push(3); . $endToken; $i++; continue }
        if ($ch -eq '{') { $opens.Push(0) }
        elseif ($ch -eq '(') {
            $opens.Push($(if (-not $inTok) { 1 } elseif ($i -gt 0 -and '<>=?*+@!'.Contains($Text[$i - 1])) { 3 } else { 2 }))
        }
        if ($separators.Contains($ch)) { . $endSegment; $commentMayOpen = $true; $i++; continue }
        $null = $cur.Append($ch); $inTok = $true
        $i++
    }
    . $endSegment
    return , $segs
}

function Get-ProgramLeaf([string]$T) {
    $leaf = ($T -split '[\\/]')[-1].ToLowerInvariant()
    if ($leaf.EndsWith('.exe')) { $leaf = $leaf.Substring(0, $leaf.Length - 4) }
    return $leaf
}

function Test-ShortCluster([string]$T, [char]$Letter, [string]$ValueLetters) {
    # True when a short-flag cluster such as -fu sets $Letter before any flag that takes a value.
    if ($T -cnotmatch '^-[A-Za-z]+$') { return $false }
    foreach ($c in $T.Substring(1).ToCharArray()) {
        if ($c -ceq $Letter) { return $true }
        if ($ValueLetters.Contains([string]$c)) { return $false }
    }
    return $false
}

function Test-LongOption([string]$T, [string]$Full, [int]$Min) {
    # git accepts an unambiguous abbreviation of a long option; $Min is the shortest one that is
    # not also the start of another option of the same subcommand.
    $name = $T.Split('=')[0]
    return ($name -ceq $Full -or ($name.Length -ge $Min -and $Full.StartsWith($name, [StringComparison]::Ordinal)))
}

function Test-KillSwitchWrite($Argv) {
    # `gh variable set|delete MEFOR_AFK_KILL`, or `gh api` on its path with a method other than GET:
    # -X/--method, or a field or input, which makes gh send a POST.
    $words = @($Argv | ForEach-Object { $_.T })
    if (-not @($words | Where-Object { $_ -match 'MEFOR_AFK_KILL' }).Count) { return $false }
    if ($words.Count -ge 2 -and $words[0] -eq 'variable' -and $words[1] -in @('set', 'delete', 'remove')) { return $true }
    if (-not $words.Count -or $words[0] -ne 'api') { return $false }
    for ($p = 1; $p -lt $words.Count; $p++) {
        $w = $words[$p]
        if ($w -cin @('-X', '--method') -and $p + 1 -lt $words.Count) { if ($words[$p + 1] -ne 'GET') { return $true } }
        elseif ($w -cmatch '^(-X|--method=)(.+)$') { if ($Matches[2] -ne 'GET') { return $true } }
        elseif ($w -cin @('-f', '-F', '--field', '--raw-field', '--input')) { return $true }
    }
    return $false
}

function Get-ConfigOverrideHit([string]$Option, [string]$Pair) {
    # A config override that points the hooks elsewhere skips them as surely as --no-verify; an
    # include can load a file that does the same; an alias can run a git command under a new name,
    # or any shell command with `!`; a remote's mirror setting, valueless meaning true, turns a plain
    # push into a forced one, and so can a `+` push refspec, while a `:<dst>` one deletes (a bare `:`
    # is the matching refspec, recorded all the same). -match folds case, as git does for a section and
    # variable name; it also folds a subsection, which git does not, and so records more, never less.
    if ($Pair -match '^core\.hooksPath=') { return "git $Option core.hooksPath (hook bypass)" }
    if ($Pair -match '^include\.path=') { return "git $Option include.path (config include, can bypass hooks)" }
    if ($Pair -match '^includeIf\.') { return "git $Option includeIf (config include, can bypass hooks)" }
    if ($Pair -match '^alias\.') { return "git $Option alias (command alias override)" }
    # Under --config-env the text after `=` names an environment variable, so the refspec is unseen.
    $push = if ($Option -ceq '--config-env') { 'push=' } else { 'push=[+:]' }
    if ($Pair -match "^remote\..+\.(mirror(=|$)|$push)") { return "git $Option remote mirror or push refspec (can force a push)" }
    return $null
}

# Global options taking their value as the next argument. The first list is the one origin/main read
# with before BACKLOG #5448; it skips the value of --exec-path, which takes none, and misses
# --config-env, --attr-source and --shallow-file, which do (measured on git 2.55.0). Both parses run
# and every hit either one sees is recorded, because a tripwire may only tighten: under the first, a
# Class C word in the value position (`git --attr-source reset log --hard`) is the subcommand.
# Resolve-GitSubcommand in block-blanket-git-stage.ps1 kept a copy of the first list. BACKLOG #5450
# changes that copy on its own branch, whose wider list keeps --exec-path, so the lists here and
# there differ, at least until one is changed to match the other; nothing tests them together.
$script:GitValuedOptionLists = @(
    @('-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix'),
    @('-C', '-c', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--attr-source', '--shallow-file')
)

function Find-GitTripwires($Argv, $Hits) {
    $starts = [System.Collections.Generic.List[int]]::new()
    foreach ($valued in $script:GitValuedOptionLists) {
        $k = 0
        # Global options before the subcommand.
        while ($k -lt $Argv.Count -and $Argv[$k].T.StartsWith('-')) {
            $t = $Argv[$k].T
            $next = if ($k + 1 -lt $Argv.Count) { $Argv[$k + 1].T } else { '' }
            # --config-env is -c with the value read from an environment variable, in both spellings
            # git accepts (BACKLOG #5448): `--config-env=<key>=<var>` and `--config-env <key>=<var>`.
            # The option NAME is matched case-sensitively, as git does; only the key folds.
            $hit = if ($t -cin @('-c', '--config-env')) { Get-ConfigOverrideHit $t $next }
            elseif ($t -cmatch '^--config-env=(.*)$') { Get-ConfigOverrideHit '--config-env' $Matches[1] }
            if ($hit) { $Hits.Add($hit) }
            if ($t -cin $valued) { $k++ }
            $k++
        }
        if ($k -lt $Argv.Count -and -not $starts.Contains($k)) { $starts.Add($k) }
    }
    foreach ($k in $starts) { Find-GitSubcommandTripwires $Argv $k $Hits }
}

function Find-GitSubcommandTripwires($Argv, [int]$k, $Hits) {
    $sub = $Argv[$k].T
    $rest = @(if ($k + 1 -lt $Argv.Count) { $Argv[($k + 1)..($Argv.Count - 1)] })
    # A flag is an unquoted token, or a quoted one that is a single flag-shaped word: the shell
    # hands git `--force` either way. A quoted word right after an option that takes a value is
    # that value (`-m "--no-verify"`), not a flag.
    $valued = @('-m', '--message', '-F', '--file', '-C', '-c', '-t', '--template', '-o', '--push-option')
    $flags = @(for ($p = 0; $p -lt $rest.Count; $p++) {
            $t = $rest[$p]
            $after = $p -gt 0 -and $rest[$p - 1].T -cin $valued
            if (-not $t.Q -or ($t.T -cmatch '^--?[A-Za-z][\w-]*(=\S*)?$' -and -not $after)) { $t.T }
        })
    # The record names acts, never command text, and the first parse can put an option's value (a path,
    # a key=VAR) where the subcommand goes; only a subcommand-shaped word is named.
    $subName = if ($sub -cmatch '^[a-z][a-z0-9-]*$') { $sub } else { '<subcommand>' }
    if (@($flags | Where-Object { Test-LongOption $_ '--no-verify' 9 }).Count) { $Hits.Add("git $subName --no-verify") }
    switch -CaseSensitive ($sub) {
        'commit' {
            # -u takes its mode stuck on (`-uno`), so it ends a cluster like the value letters.
            if (@($flags | Where-Object { Test-ShortCluster $_ ([char]'n') 'mFCctu' }).Count) { $Hits.Add('git commit -n (no-verify)') }
        }
        'reset' {
            if (@($flags | Where-Object { Test-LongOption $_ '--hard' 4 }).Count) { $Hits.Add('git reset --hard') }
        }
        'push' {
            foreach ($f in $flags) {
                if ((Test-LongOption $f '--force' 6) -or $f.StartsWith('--force-w') -or (Test-LongOption $f '--mirror' 4) -or
                    (Test-ShortCluster $f ([char]'f') 'o')) { $Hits.Add('git push --force') }
                if ((Test-LongOption $f '--delete' 4) -or (Test-LongOption $f '--prune' 5) -or
                    (Test-ShortCluster $f ([char]'d') 'o')) { $Hits.Add('git push ref deletion') }
            }
            $positional = [System.Collections.Generic.List[string]]::new()
            for ($p = 0; $p -lt $rest.Count; $p++) {
                $t = $rest[$p].T
                if ($t.StartsWith('-')) {
                    if ($t -cin @('-o', '--push-option', '--repo', '--receive-pack', '--exec')) { $p++ }
                    continue
                }
                $positional.Add($t)
            }
            # The first positional is the remote; every later one is a refspec.
            foreach ($spec in @($positional | Select-Object -Skip 1)) {
                if ($spec.StartsWith('+')) { $Hits.Add('git push --force') }
                if ($spec.StartsWith(':') -and $spec.Length -gt 1) { $Hits.Add('git push ref deletion') }
            }
        }
    }
}

function Remove-TripwireBodies([string]$Command) {
    # Heredoc bodies and here-strings are file content or messages, not commands. The delimiter may
    # be quoted or backslash-escaped, and may hold dots and dashes (`<<"END-OF-MSG"`, `<<\EOF`).
    # Only the body lines and the terminator go: the opener line stays, because a command after the
    # heredoc on that line (`cat <<EOF | git commit --no-verify -F -`) is a command. The body is
    # whole lines matched lazily, so an empty body ends at its own terminator.
    $text = [regex]::Replace($Command, '(<<-?[ \t]*\\?([''"]?)([\w.-]+)\2[^\n]*\n)(?:[^\n]*\n)*?[ \t]*\3[ \t]*\r?(?=\n|$)', '$1')
    $text = [regex]::Replace($text, '(?s)@''\r?\n.*?\r?\n''@', "''")
    return [regex]::Replace($text, '(?s)@"\r?\n.*?\r?\n"@', "''")
}

function Get-TripwireDialects([string]$Text, [string]$Shell) {
    # The literal reading, and the reading of the shell that runs the text: $Shell is the tool's
    # (Bash or PowerShell) or the one a `-c` names; unknown reads both. Reading the other shell's
    # escapes too would shift every later span in text that merely holds its escape character (a
    # path ending `\` under PowerShell) and record acts that are only mentioned. A reading whose
    # escape character the text lacks would only repeat the literal one, so it is skipped. Either
    # character counts for either shell, because the literal reading joins a line ending in either,
    # and each shell joins only on its own. A doubled quote alone changes content, never where
    # spans end.
    $dialects = @('literal')
    if ($Text.Contains('\') -or $Text.Contains('`')) {
        if ($Shell -in @('bash', '')) { $dialects += 'bash' }
        if ($Shell -in @('pwsh', '')) { $dialects += 'pwsh' }
    }
    return $dialects
}

function Get-TripwireCommentModes([string]$Text, [string]$Shell) {
    # The comment readings to run (Split-TripwireSegments' $Comments): 'text' always, and, where the
    # text holds one of these places a shell could read a `#` otherwise (one right after a `)` or
    # `}`, a line continuation between them included, or a block comment's open or close), also
    # the shell's own: 'bash' for bash, 'pwsh' for PowerShell, both for an unknown shell. A body
    # read as cmd gets 'text' alone, though cmd has no `#` comment (the header's bypass 4). These
    # are at least not all the places a shell reads a `#` otherwise (bypasses 1 and 3).
    $modes = @('text')
    if ($Text -match '#>|<#|[)}](?:[\\`]\r?\n)*#') {
        if ($Shell -in @('bash', '')) { $modes += 'bash' }
        if ($Shell -in @('pwsh', '')) { $modes += 'pwsh' }
    }
    return $modes
}

# Words that can stand in front of the command they govern.
$script:CommandPrefixes = @('sudo', 'command', 'exec', 'time', 'nohup', 'env', 'do', 'then', 'else', 'if', 'while', 'until', '!', '.', 'elif')

function Find-Tripwires([string]$Command, [int]$Depth, $Hits, [string]$Shell = '', [string]$Cwd = '', $Found = $null, [bool]$MovedBefore = $false) {
    # $Found, when given, collects for the stopping tripwires (BACKLOG #4408): Commits, each
    # `git commit` with the directory it runs in; Merges, each merge act; and Staged, the files an
    # earlier `git add`, `git rm` or `git mv` named. $MovedBefore says the environment the text runs
    # in already moved the repository or index.
    if ($Depth -gt 2 -or -not $Command) { return }
    $text = Remove-TripwireBodies $Command
    $skip = $script:CommandPrefixes
    # An act any reading sees is recorded (Get-TripwireDialects says which readings run). A STOP is
    # taken only from the readings of the shell that runs the text: a reading that mis-closes an
    # escaped quote can invent a `git commit` the shell never runs, and a record may over-count
    # where a deny may not. Within the shell's own escapes, every comment reading's stops are kept
    # (Get-TripwireCommentModes): where a `#` may or may not be a comment, each way can hide a
    # command. Those readings are at least not every way a shell reads a `#` (the header's bypasses
    # 1, 3 and 4).
    $dialects = @(Get-TripwireDialects $text $Shell)
    $stopDialect = Get-StopDialect $text $Shell
    $commentModes = @(Get-TripwireCommentModes $text $Shell)
    # A call to [Environment]::SetEnvironmentVariable naming one of the four moves them for the
    # whole text, a commit before it included: its position among the segments is not read, and a
    # mention of it in quoted text counts too (an over-stop).
    $setsPlace = $text -match "SetEnvironmentVariable\s*\(\s*['`"]?$($script:GitPlaceVars)['`"]?\s*,"
    $scannedBodies = [System.Collections.Generic.HashSet[string]]::new()
    # Each reading collects its own staged files, so one reading's add after a commit never counts
    # before it in another; what they staged is handed back to the caller's reading at the end.
    $stagedBefore = @(if ($Found) { $Found.Staged })
    $stagedHere = [System.Collections.Generic.List[object]]::new()
    foreach ($dialect in $dialects) {
      foreach ($comments in $commentModes) {
        # A `cd` moves the directory the commands after it run in, within one reading.
        $dir = $Cwd
        # Set once the environment moves the repository or index; a later `cd` does not undo it.
        $envMoved = $MovedBefore -or $setsPlace
        $pushed = [System.Collections.Generic.Stack[string]]::new()
        # A reading the stops are not taken from still collects, into Seen and SeenMerges: what it
        # alone sees is judged and recorded, never stopped (Find-Tripwires' caller).
        $stopReading = $dialect -eq $stopDialect
        $collect = $null
        if ($Found) {
            # Assigned, not piped: a pipeline would unroll the lists.
            if ($stopReading) { $commits = $Found.Commits; $merges = $Found.Merges }
            else { $commits = $Found.Seen; $merges = $Found.SeenMerges }
            $collect = [pscustomobject]@{
                Commits    = $commits
                Merges     = $merges
                Staged     = [System.Collections.Generic.List[object]]::new([object[]]$stagedBefore)
                Seen       = $Found.Seen
                SeenMerges = $Found.SeenMerges
            }
        }
        foreach ($whole in (Split-TripwireSegments $text $dialect $comments)) {
            # GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or GIT_COMMON_DIR given a value: for the rest of
            # the text (an export, a bare or PowerShell assignment), whatever directory a later `cd`
            # names, or for this command alone (an assignment in front of it). A mention that sets no
            # value (`export GIT_DIR`, `declare -p`, a read, `= $null`) moves nothing.
            $place = Get-GitPlaceAssignment $whole
            if ($place -eq 'on') { $envMoved = $true }
            # Each start the segment may have (Get-TripwireSegmentStarts) is read as a command.
            foreach ($seg in (Get-TripwireSegmentStarts $whole)) {
                if (@($seg | Where-Object { -not $_.Q -and $_.T -match '^-AllowOrphanedAllocations(:\$?true)?$' }).Count) {
                    $Hits.Add('-AllowOrphanedAllocations')
                }
                $k = 0
                $progText = $null
                # Skip an environment assignment (X=1), a PowerShell assignment ($r = ..., $null = ...,
                # `${env:X} = ...`) and the keywords that can stand in front of a command. A
                # PowerShell assignment's value can itself be a command (`$env:X = git commit`,
                # `$r=git commit`), which is read as the command (BACKLOG #4408). A typed, multiple,
                # member, `??=` or other compound assignment stops this loop at a word it does not
                # skip, so its value is not read (the header's bypass 5).
                while ($k -lt $seg.Count) {
                    $t = $seg[$k]
                    if ($t.Q) { break }
                    if ($t.T -match '^[A-Za-z_][A-Za-z0-9_]*\+?=' -or $t.T -match '^\$[\w:]+(\+?=)?$' -or
                        $t.T -in @('=', '+=') -or $skip -contains $t.T) { $k++; continue }
                    # `${x} = ...` splits into `$`, `x` and the assignment; a `$` alone otherwise opens
                    # a `$(...)`, whose command runs, so the word after it is read as the command.
                    if ($t.T -eq '$') {
                        $k += $(if ($k + 2 -lt $seg.Count -and $seg[$k + 1].T -match '^[\w:]+$' -and $seg[$k + 2].T -match '^\+?=') { 2 } else { 1 })
                        continue
                    }
                    if ($t.T -match '^(\$[\w:]+)?\+?=(.+)$') { $progText = $Matches[2] }
                    break
                }
                if ($k -ge $seg.Count) { continue }
                $segMoved = $envMoved -or $place -eq 'here'
                $segDir = $dir
                # pre-commit's own skip list, set in front of the command it governs.
                if (@($seg[0..$k] | Where-Object { -not $_.Q -and $_.T -match '^SKIP=.' }).Count) { $Hits.Add('SKIP= (pre-commit hook skip)') }
                $prog = Get-ProgramLeaf $(if ($progText) { $progText } else { $seg[$k].T })
                $argv = @(if ($k + 1 -lt $seg.Count) { $seg[($k + 1)..($seg.Count - 1)] })
                if ($prog -in @('bash', 'sh', 'zsh', 'dash', 'pwsh', 'powershell', 'cmd')) {
                    for ($a = 0; $a -lt $argv.Count; $a++) {
                        $t = $argv[$a].T
                        $isCmd = if ($prog -eq 'cmd') { $t -in @('/c', '/k') }
                        elseif ($prog -in @('pwsh', 'powershell')) { $t -match '^-(c|co|com|comm|comma|comman|command)$' }
                        else { $t -cmatch '^-[a-z]*c$' }
                        if ($isCmd) {
                            $body = (@($argv | Select-Object -Skip ($a + 1) | ForEach-Object { $_.T }) -join ' ')
                            $inner = if ($prog -in @('pwsh', 'powershell')) { 'pwsh' } elseif ($prog -eq 'cmd') { 'cmd' } else { 'bash' }
                            # Two readings often give one body, but each reading's visit runs,
                            # because each collects its own staged files for its commits.
                            # The key holds no staged files, so the same body later in the
                            # text, after another add, is skipped too (the header's bypass 9).
                            $seen = "$inner|$segDir|$(if ($collect) { "$dialect|$comments" })|$([bool]$segMoved)|$body"
                            if ($scannedBodies.Add($seen)) { Find-Tripwires $body ($Depth + 1) $Hits $inner $segDir $collect ([bool]$segMoved) }
                            break
                        }
                        if ($prog -in @('pwsh', 'powershell') -and $t -match '^-(f|fi|fil|file)$' -and $a + 1 -lt $argv.Count) {
                            $prog = Get-ProgramLeaf $argv[$a + 1].T
                            $argv = @($argv | Select-Object -Skip ($a + 2))
                            break
                        }
                    }
                }
                if ($prog -eq 'git') {
                    Find-GitTripwires $argv $Hits
                    $call = if ($collect) { Get-GitCall $argv $segDir }
                    if ($call -and $call.Sub -ceq 'commit') {
                        # `-C` does not undo a moved repository or index. Words is every word of the
                        # commit's own command, in order, for the approval code.
                        $collect.Commits.Add([pscustomobject]@{
                                Dir    = $call.Dir
                                Args   = $call.Args
                                Moved  = [bool]($segMoved -or $call.Moved)
                                Words  = (@($seg | ForEach-Object { $_.T }) -join [char]1)
                                Staged = @($collect.Staged)
                            })
                    } elseif ($call -and $call.Sub -cin @('add', 'rm', 'mv') -and -not $segMoved -and -not $call.Moved -and
                        $call.Dir -and $call.Dir -ne $script:CdMissing) {
                        foreach ($p in @(Get-StagedPaths $call.Sub $call.Args $call.Dir)) { $collect.Staged.Add($p) }
                    }
                } elseif ($prog -eq 'gh') {
                    if (Test-KillSwitchWrite $argv) { $Hits.Add('a write to the MEFOR_AFK_KILL kill switch') }
                    $merge = if ($collect) { Get-MergeAct $argv }
                    if ($merge) { $collect.Merges.Add([pscustomobject]@{ Dir = $segDir; Repo = $merge.Repo; What = $merge.What; Act = $merge.Act }) }
                } elseif ($prog -in @('remove.ps1', 'claim.ps1')) {
                    if (@($argv | Where-Object { -not $_.Q -and $_.T -match '^-Force(:\$?true)?$' }).Count) { $Hits.Add("$prog -Force") }
                } elseif ($prog -in @('cd', 'chdir', 'pushd', 'set-location', 'sl', 'push-location')) {
                    $to = Get-CdTarget $argv $dir
                    if ($prog -in @('pushd', 'push-location')) { $pushed.Push([string]$dir) }
                    # A `cd` that fails leaves the shell where it was; a target the text cannot tell does not.
                    if ($to -ne $script:CdMissing) { $dir = $to }
                } elseif ($prog -in @('popd', 'pop-location')) {
                    $dir = if ($pushed.Count) { $pushed.Pop() } else { '' }
                }
            }
        }
        # Only a stop reading's adds go back to the caller's reading, as before the other readings collected.
        if ($collect -and $stopReading) { foreach ($p in @($collect.Staged | Select-Object -Skip $stagedBefore.Count)) { $stagedHere.Add($p) } }
      }
    }
    if ($Found) { foreach ($p in $stagedHere) { $Found.Staged.Add($p) } }
}

function Get-TripwireSegmentStarts($Seg) {
    # Where a segment's command may start: at its first word; after each unquoted word ending in a
    # block comment's close (a `#` then a `>`), since PowerShell runs what follows one that ends a
    # comment opened at a command's start (an over-stop where the comment is inline, or the close
    # has no open and so opens a line comment: the header's over-stop 11); and after
    # each quoted word shaped like an assignment at its head (`"X=1" git ...`), which bash runs as a
    # command when the name is quoted and skips as an assignment when only the value is. Reading
    # every start adds text; none is dropped.
    $parts = [System.Collections.Generic.List[object]]::new()
    $parts.Add($Seg)
    $head = $true
    for ($m = 0; $m -lt $Seg.Count - 1; $m++) {
        $t = $Seg[$m]
        $assignment = $t.T -match '^[A-Za-z_][A-Za-z0-9_]*\+?='
        if (($head -and $assignment -and $t.Q) -or (-not $t.Q -and $t.T.EndsWith('#>'))) { $parts.Add(@($Seg[($m + 1)..($Seg.Count - 1)])) }
        $head = $head -and $assignment
    }
    return , $parts.ToArray()
}

# The variables that move git's repository, work tree or index away from the directory a command
# runs in, as a regex alternation.
$script:GitPlaceVars = 'GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)'
# PowerShell commands that write the item their path names, through the env: drive too.
$script:EnvSetCommands = @('set-item', 'si', 'new-item', 'ni', 'set-content', 'add-content', 'ac')
# PowerShell commands that write only their destination.
$script:EnvCopyCommands = @('copy-item', 'cpi', 'rename-item', 'rni', 'move-item', 'mi')

function Get-GitPlaceAssignment($Seg) {
    # 'here' when this segment gives GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE or GIT_COMMON_DIR a value
    # for its own command only (`GIT_DIR=x git commit`, the value quoted or not); 'on' when it gives
    # one for the rest of the text (`export GIT_DIR=x`, `declare -x`, a bare `GIT_DIR=x`, `read
    # GIT_DIR`, `printf -v GIT_DIR`, `$env:GIT_DIR = 'x'`, `Set-Item env:GIT_DIR x`, a Copy-Item,
    # Move-Item or Rename-Item by those names or `cpi`, `mi` and `rni` whose destination is one; the
    # `copy`, `cp` and `ren` aliases are not read, the header's bypass 8, and a Move-Item there is
    # an over-stop, since PowerShell refuses it); $null when it only mentions one: `export
    # GIT_DIR` with no value, `declare -p`, `unset`, a read of its value, or `$env:GIT_DIR = $null`, which clears it. Names
    # match in any case, as Windows reads them.
    $v = $script:GitPlaceVars
    $name = "^(env:[\\/]*)?$v$"
    $lead = (@($Seg | Select-Object -First 4 | ForEach-Object { $_.T }) -join '')
    if ($lead -match "^\`$env:$v\+?=(.*)$") { return $(if ($Matches[2] -eq '$null') { $null } else { 'on' }) }
    $k = 0
    $hit = $false
    while ($k -lt $Seg.Count) {
        $t = $Seg[$k].T
        if ($t -match '^[A-Za-z_][A-Za-z0-9_]*\+?=') { if ($t -match "^$v\+?=") { $hit = $true }; $k++; continue }
        if (-not $Seg[$k].Q -and $script:CommandPrefixes -contains $t) { $k++; continue }
        break
    }
    if ($hit) { return $(if ($k -lt $Seg.Count) { 'here' } else { 'on' }) }
    if ($k -ge $Seg.Count) { return $null }
    $prog = Get-ProgramLeaf $Seg[$k].T
    $rest = @(if ($k + 1 -lt $Seg.Count) { $Seg[($k + 1)..($Seg.Count - 1)] })
    $words = @($rest | ForEach-Object { $_.T })
    if ($prog -in @('export', 'declare', 'typeset', 'local', 'readonly') -and @($words | Where-Object { $_ -match "^$v\+?=" }).Count) { return 'on' }
    if ($prog -in @('read', 'mapfile', 'readarray') -and @($words | Where-Object { $_ -match "^$v$" }).Count) { return 'on' }
    if ($prog -eq 'printf') {
        for ($p = 0; $p -lt $words.Count - 1; $p++) { if ($words[$p] -ceq '-v' -and $words[$p + 1] -match "^$v$") { return 'on' } }
    }
    if ($prog -notin $script:EnvSetCommands -and $prog -notin $script:EnvCopyCommands) { return $null }
    # A PowerShell command writing an item: only the item written counts, never a value or another
    # file. Read: its -Path, -Name, -Destination and -NewName values and its positional words.
    $env = "^env:[\\/]*$v$"
    $given = @{}
    $positional = [System.Collections.Generic.List[string]]::new()
    for ($p = 0; $p -lt $words.Count; $p++) {
        $w = $words[$p]
        if ($w -match '^-(path|literalpath|pspath|lp|name|n|dest|destination|newname|value|filter|include|exclude|credential|itemtype|type|encoding)$') {
            if ($p + 1 -lt $words.Count) { $given[$Matches[1].ToLowerInvariant()] = $words[$p + 1]; $p++ }
            continue
        }
        if (-not $w.StartsWith('-')) { $positional.Add($w) }
    }
    $path = @($given['path'], $given['literalpath'], $given['pspath'], $given['lp']) + @($positional | Select-Object -First 1) | Where-Object { $_ }
    if ($prog -in $script:EnvSetCommands) {
        if (@($path | Where-Object { $_ -match $env }).Count) { return 'on' }
        # `New-Item -Path env: -Name GIT_DIR`.
        $named = @($given['name'], $given['n']) | Where-Object { $_ }
        if (@($path | Where-Object { $_ -match '^env:[\\/]*$' }).Count -and @($named | Where-Object { $_ -match "^$v$" }).Count) { return 'on' }
        return $null
    }
    # A copy or move writes its destination; a rename names a new item in the source's drive.
    $dest = @($given['dest'], $given['destination']) + @($positional | Select-Object -Skip 1 -First 1) | Where-Object { $_ }
    if (@($dest | Where-Object { $_ -match $env }).Count) { return 'on' }
    if ($prog -in @('rename-item', 'rni') -and @($path | Where-Object { $_ -match '^env:' }).Count -and
        @(@($given['newname']) + $dest | Where-Object { $_ -match "^$v$" }).Count) { return 'on' }
    return $null
}

function ConvertFrom-ShellPath([string]$Path) {
    # A path as .NET reads it: `~` expanded, and Git Bash's /d/x spelling of D:\x translated where
    # nothing exists at /d/x itself.
    if ($Path -eq '~' -or $Path -match '^~[\\/]') { return $HOME + $Path.Substring(1) }
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\' -and $Path -match '^/([A-Za-z])(/.*)?$' -and
        -not (Test-TripwireExists $Path -OnTimeout $true) -and -not (Test-TripwireExists $Path -Directory -OnTimeout $true)) {
        return $Matches[1] + ':/' + ([string]$Matches[2]).TrimStart('/')
    }
    return $Path
}

function Resolve-TripwirePath([string]$Base, [string]$Path) {
    # The full path a file argument names from $Base, existing or not; $null when the text cannot tell.
    $p = ConvertFrom-ShellPath $Path
    if (-not [System.IO.Path]::IsPathRooted($p)) {
        if (-not $Base) { return $null }
        $p = [System.IO.Path]::Combine($Base, $p)
    }
    try { return [System.IO.Path]::GetFullPath($p) } catch { return $null }
}

# A shell redirection word (`<<EOF`, `2>&1`, `> f`, `*>&1`); its target is the rest, or the next word.
$script:RedirectPattern = '^(\d*|&|\*)(<<<|<<-?|<|>>|>\||>)(.*)$'

function Get-StagedPaths([string]$Sub, $CallArgs, [string]$Dir) {
    # The files a `git add`, `git rm` or `git mv` names literally: Full, the full path, and Gone,
    # whether the commit would record it as removed (every `git rm` path, and a `git mv` source).
    # Not followed, at least: an option such as -A, -u or --pathspec-from-file, pathspec magic
    # (`:/`, `:(glob)`), a glob, a variable, and a directory (`.` included), the broad forms.
    $named = [System.Collections.Generic.List[string]]::new()
    $ended = $false
    for ($p = 0; $p -lt $CallArgs.Count; $p++) {
        $t = $CallArgs[$p].T
        if (-not $ended -and $t -match $script:RedirectPattern) {
            if (-not $Matches[3]) { $p++ }
            continue
        }
        if (-not $ended -and $t -ceq '--') { $ended = $true; continue }
        if (-not $ended -and $t.StartsWith('-')) { continue }
        $named.Add($t)
    }
    $out = [System.Collections.Generic.List[object]]::new()
    for ($p = 0; $p -lt $named.Count; $p++) {
        $t = $named[$p]
        if (-not $t -or $t.StartsWith(':') -or $t -match '[$%`*?\[]') { continue }
        $full = Resolve-TripwirePath $Dir $t
        if (-not $full -or (Test-TripwireExists $full -Directory -OnTimeout $false)) { continue }
        $gone = $Sub -ceq 'rm' -or ($Sub -ceq 'mv' -and $p -lt $named.Count - 1)
        $out.Add([pscustomobject]@{ Full = $full; Gone = $gone })
    }
    return $out.ToArray()
}

# --------------------------------------------------------------------- the stopping tripwires (#4408)

function Get-TripwireProp($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}

function Invoke-TripwireProcess([string]$File, [string[]]$ArgList, [datetime]$Deadline) {
    # One child process, bounded by $Deadline: @{ Code; Out }, or $null when it could not start or
    # did not finish in time. A grandchild can hold the pipe open after the child exits, so the read
    # has the same deadline, as Invoke-Bounded in scripts/coord/claim.ps1 does.
    if ($Deadline -le [DateTime]::UtcNow) { return $null }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($File)
    foreach ($a in $ArgList) { $psi.ArgumentList.Add($a) }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    try { $proc = [System.Diagnostics.Process]::Start($psi) } catch { return $null }
    try {
        $proc.StandardInput.Close()
        $out = $proc.StandardOutput.ReadToEndAsync()
        $null = $proc.StandardError.ReadToEndAsync()
        $left = [int][Math]::Max(0, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $proc.WaitForExit($left)) {
            try { $proc.Kill($true) } catch { $null = $_ }
            return $null
        }
        $left = [int][Math]::Max(0, ($Deadline - [DateTime]::UtcNow).TotalMilliseconds)
        if (-not $out.Wait($left)) { return $null }
        return [pscustomobject]@{ Code = $proc.ExitCode; Out = $out.Result }
    } finally {
        $proc.Dispose()
    }
}

function Invoke-TripwireGit([string]$Dir, [string[]]$GitArgs) {
    # One local git call in $Dir, bounded at 5 seconds and by this call's git budget.
    # --no-optional-locks keeps a read from refreshing the index, which would take index.lock under
    # the commit this hook is judging; core.fsmonitor=false keeps a daemon from starting.
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    $budgetEnds = $script:GitBudgetEnds + $script:ProbeClock.Elapsed
    if ($budgetEnds -lt $deadline) { $deadline = $budgetEnds }
    return Invoke-TripwireProcess 'git' (@('--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', $Dir) + $GitArgs) $deadline
}

$script:FileExists = [System.IO.File].GetMethod('Exists', [type[]]@([string]))
$script:DirectoryExists = [System.IO.Directory].GetMethod('Exists', [type[]]@([string]))

function Get-TripwireProbeLeft {
    # Milliseconds left of the shared file system budget (ProbeBudgetMs).
    return [int][Math]::Max(0, $script:ProbeBudgetMs - $script:ProbeClock.ElapsedMilliseconds)
}

function Test-TripwireExists([string]$Path, [switch]$Directory, [bool]$OnTimeout) {
    # File.Exists or Directory.Exists, bounded by the shared file system budget: a path on a share
    # whose server does not answer can hold a probe for tens of seconds. Past the budget it returns
    # $OnTimeout and sets ProbeTimedOut, which stops every commit and merge act in the call. The
    # probe runs on a thread-pool thread, which does not hold the process open if it never returns.
    if (-not $Path) { return $false }
    $method = if ($Directory) { $script:DirectoryExists } else { $script:FileExists }
    $probe = [System.Delegate]::CreateDelegate([Func[bool]], $Path, $method)
    $task = [System.Threading.Tasks.Task[bool]]::new($probe)
    $script:ProbeClock.Start()
    try {
        $task.Start()
        $done = $task.Wait((Get-TripwireProbeLeft))
    } finally {
        $script:ProbeClock.Stop()
    }
    if ($done) { return $task.Result }
    $script:ProbeTimedOut = $true
    return $OnTimeout
}

function Invoke-TripwireBoundedRead([string]$Script, [object[]]$ArgList) {
    # Runs $Script, a file read, in a runspace of its own, bounded by the shared file system budget:
    # @{ Done = $true; Value } when it finished, @{ Done = $false } when it ran out of the budget,
    # which also sets ProbeTimedOut. An error the read raises is thrown here, as it would have been
    # in-process. A runspace's thread does not hold the process open if the read never returns.
    # $Script opens with its param() block, so the error preference is set in a statement before it.
    $ps = [powershell]::Create()
    # Opened before the budget's clock starts: opening is local work, not a wait on the file system.
    $ps.Runspace = [runspacefactory]::CreateRunspace()
    $ps.Runspace.Open()
    $null = $ps.AddScript("`$ErrorActionPreference = 'Stop'").AddStatement().AddScript($Script)
    foreach ($a in $ArgList) { $null = $ps.AddArgument($a) }
    $script:ProbeClock.Start()
    try {
        $async = $ps.BeginInvoke()
        $done = $async.AsyncWaitHandle.WaitOne((Get-TripwireProbeLeft))
    } finally {
        $script:ProbeClock.Stop()
    }
    if (-not $done) {
        $script:ProbeTimedOut = $true
        # Asked to stop, not waited on: a read blocked on a dead share may never return.
        try { $null = $ps.BeginStop($null, $null) } catch { $null = $_ }
        return [pscustomobject]@{ Done = $false; Value = $null }
    }
    try {
        return [pscustomobject]@{ Done = $true; Value = @($ps.EndInvoke($async)) }
    } finally {
        $ps.Runspace.Dispose()
        $ps.Dispose()
    }
}

# What Resolve-TripwireDir returns for a directory that does not exist: `git -C` there fails, and so
# does a `cd`, which leaves the shell where it was.
$script:CdMissing = '<missing>'

function Resolve-TripwireDir([string]$Base, [string]$Path) {
    # Where a `cd` or `git -C` lands; $null when the text cannot tell (a variable, a glob, or a
    # relative path from a directory already unknown); $script:CdMissing for a directory that does
    # not exist.
    if (-not $Path) { return $Base }
    if ($Path -match '[$%`*?]') { return $null }
    $p = Resolve-TripwirePath $Base $Path
    if (-not $p) { return $null }
    if (-not (Test-TripwireExists $p -Directory -OnTimeout $true)) {
        # A POSIX path .NET cannot resolve (Git Bash's /tmp) may exist for the shell, so it is unknown.
        if ((ConvertFrom-ShellPath $Path).StartsWith('/') -and [System.IO.Path]::DirectorySeparatorChar -eq '\') { return $null }
        return $script:CdMissing
    }
    return $p
}

function Get-CdTarget($Argv, [string]$Dir) {
    # The directory after `cd`, `Set-Location` and the like; $null for `cd -` and a bare `cd`, whose
    # targets the text does not hold.
    $words = @($Argv | ForEach-Object { $_.T })
    for ($a = 0; $a -lt $words.Count; $a++) {
        $w = $words[$a]
        if ($w -match '^-(Path|LiteralPath)$') { return $(if ($a + 1 -lt $words.Count) { Resolve-TripwireDir $Dir $words[$a + 1] } else { $null }) }
        if ($w -eq '-') { return $null }
        # A flag (bash's -P, -L), or cmd's /d.
        if ($w.StartsWith('-') -or $w -eq '/d' -or $w -eq '/D') { continue }
        return Resolve-TripwireDir $Dir $w
    }
    return $null
}

function Get-GitCall($Argv, [string]$Dir) {
    # A `git ...` call: its subcommand, the directory it runs in and its arguments after the
    # subcommand, read with the corrected global-option list. `-C` moves the directory as git does;
    # --git-dir, --work-tree and --bare move the repository or work tree where this hook does not
    # follow, which Moved says.
    $valued = $script:GitValuedOptionLists[1]
    $moved = $false
    $k = 0
    while ($k -lt $Argv.Count -and $Argv[$k].T.StartsWith('-')) {
        $t = $Argv[$k].T
        if ($t -ceq '-C') {
            $Dir = if ($k + 1 -lt $Argv.Count) { Resolve-TripwireDir $Dir $Argv[$k + 1].T } else { '' }
            # git fails there, so nothing is committed.
            if ($Dir -eq $script:CdMissing) { $Dir = '' }
        }
        elseif ($t -cmatch '^--(git-dir|work-tree)(=|$)' -or $t -ceq '--bare') { $moved = $true }
        if ($t -cin $valued) { $k++ }
        $k++
    }
    if ($k -ge $Argv.Count) { return $null }
    return [pscustomobject]@{
        Sub   = $Argv[$k].T
        Dir   = $Dir
        Moved = $moved
        Args  = @(if ($k + 1 -lt $Argv.Count) { $Argv[($k + 1)..($Argv.Count - 1)] })
    }
}

# `git commit`'s long options, read from `git commit -h` on git 2.55.0 plus its hidden
# --allow-empty and --allow-empty-message: $true for one that takes the next word as its value when
# no `=` is given. --gpg-sign and --untracked-files take a value only after `=`.
$script:CommitLongOptions = @{
    'quiet' = $false; 'verbose' = $false; 'file' = $true; 'author' = $true; 'date' = $true; 'message' = $true
    'reedit-message' = $true; 'reuse-message' = $true; 'fixup' = $true; 'squash' = $true; 'reset-author' = $false
    'trailer' = $true; 'signoff' = $false; 'template' = $true; 'edit' = $false; 'cleanup' = $true; 'status' = $false
    'gpg-sign' = $false; 'all' = $false; 'include' = $false; 'interactive' = $false; 'patch' = $false
    'only' = $false; 'dry-run' = $false; 'short' = $false; 'branch' = $false; 'ahead-behind' = $false
    'porcelain' = $false; 'long' = $false; 'null' = $false; 'amend' = $false; 'untracked-files' = $false
    'pathspec-from-file' = $true; 'pathspec-file-nul' = $false; 'allow-empty' = $false; 'allow-empty-message' = $false
}
# Options git defines without a `--no-` form, each with its value flag.
$script:CommitPlainLongOptions = @{
    'unified' = $true; 'inter-hunk-context' = $true; 'no-verify' = $false; 'verify' = $false
    'no-post-rewrite' = $false; 'post-rewrite' = $false
}

# Every name a `git commit` long option may take, with its value flag; a `--no-` form takes no value.
$script:CommitOptionNames = [System.Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
foreach ($k in $script:CommitLongOptions.Keys) { $script:CommitOptionNames[$k] = $script:CommitLongOptions[$k]; $script:CommitOptionNames["no-$k"] = $false }
foreach ($k in $script:CommitPlainLongOptions.Keys) { $script:CommitOptionNames[$k] = $script:CommitPlainLongOptions[$k] }

function Resolve-CommitLongOption([string]$Name) {
    # The `git commit` long option a `--<Name>` names, as git resolves it: the exact name, or the one
    # option it abbreviates, at any length (`--m` is --message). $null for an ambiguous abbreviation,
    # which git refuses, and for a name this table does not hold.
    $all = $script:CommitOptionNames
    $hit = if ($all.ContainsKey($Name)) { $Name } else {
        $m = @($all.Keys | Where-Object { $Name -and $_.StartsWith($Name, [StringComparison]::Ordinal) })
        if ($m.Count -eq 1) { $m[0] }
    }
    if (-not $hit) { return $null }
    return [pscustomobject]@{ Name = $hit; Valued = $all[$hit] }
}

function Get-CommitMode($CommitArgs) {
    # What `git commit` would record, from its own options: the index (no option), every tracked
    # change (-a), the named paths (pathspecs, --only being the default), or both (-i). A redirection
    # (`<<EOF`, `2>&1`, `> f`) is not a pathspec.
    $mode = [pscustomobject]@{ Dry = $false; All = $false; Include = $false; Unknown = $false; Paths = [System.Collections.Generic.List[string]]::new() }
    # The last of --dry-run and --no-dry-run wins, as git reads them, and so does the last status
    # format (--short, --porcelain, --long, or a `--no-` form, which clears it); a format makes the
    # commit a dry run whatever the dry-run flag says.
    $dryRun = $false
    $format = $false
    $block = $false
    $ended = $false
    for ($p = 0; $p -lt $CommitArgs.Count; $p++) {
        $t = $CommitArgs[$p].T
        # A PowerShell block comment in the arguments: the words this hook would read as pathspecs,
        # or as a dry run, may be inside it, so every tracked change is judged, the widest reading.
        if (-not $CommitArgs[$p].Q -and ($t.StartsWith('<#') -or $t.EndsWith('#>'))) { $mode.All = $true; $block = $true; continue }
        if (-not $ended -and $t -match $script:RedirectPattern) {
            if (-not $Matches[3]) { $p++ }
            continue
        }
        if ($ended -or -not $t.StartsWith('-') -or $t -eq '-') {
            # A variable the text does not expand: what the commit records cannot be told.
            if ($t -match '[$%`]') { $mode.Unknown = $true }
            $mode.Paths.Add($t)
            continue
        }
        if ($t -ceq '--') { $ended = $true; continue }
        if ($t.StartsWith('--')) {
            $eq = $t.IndexOf('=')
            $opt = Resolve-CommitLongOption $(if ($eq -ge 0) { $t.Substring(2, $eq - 2) } else { $t.Substring(2) })
            # An ambiguous option, which git refuses, or one this table does not know (a newer git's):
            # every tracked change is judged, the widest reading, rather than a word taken for a path.
            if (-not $opt) { $mode.All = $true; continue }
            switch -CaseSensitive ($opt.Name) {
                'all' { $mode.All = $true }
                'include' { $mode.Include = $true }
                'dry-run' { $dryRun = $true }
                'no-dry-run' { $dryRun = $false }
                # --porcelain, --short and --long imply --dry-run.
                { $_ -in @('porcelain', 'short', 'long') } { $format = $true }
                { $_ -in @('no-porcelain', 'no-short', 'no-long') } { $format = $false }
                # A path list in a file is unread here, so every tracked change is judged instead.
                'pathspec-from-file' { $mode.All = $true }
            }
            if ($opt.Valued -and $eq -lt 0) { $p++ }
            continue
        }
        $chars = $t.Substring(1).ToCharArray()
        for ($c = 0; $c -lt $chars.Count; $c++) {
            $ch = [string]$chars[$c]
            if ($ch -ceq 'a') { $mode.All = $true }
            elseif ($ch -ceq 'i') { $mode.Include = $true }
            # A value letter takes the rest of the cluster, or the next word when it ends the cluster.
            elseif ('mFCctU'.Contains($ch)) { if ($c -eq $chars.Count - 1) { $p++ }; break }
            elseif ('uS'.Contains($ch)) { break }
        }
    }
    $mode.Dry = -not $block -and ($dryRun -or $format)
    return $mode
}

function Get-RepoSlug([string]$Url) {
    # owner/name, lower case, from a GitHub remote URL or a gh --repo value; '' when it is neither.
    if ($Url -match '^(?:https?://(?:[^@/]+@)?github\.com/|git@github\.com:|ssh://git@github\.com/)([^/\s]+)/([^/\s]+?)(\.git)?/*$') {
        return "$($Matches[1])/$($Matches[2])".ToLowerInvariant()
    }
    if ($Url -match '^github\.com/([^/\s]+)/([^/\s]+)$') { return "$($Matches[1])/$($Matches[2])".ToLowerInvariant() }
    if ($Url -match '^([^/\s:]+)/([^/\s:]+)$') { return $Url.ToLowerInvariant() }
    return ''
}

function Get-DirRepoSlug([string]$Dir) {
    $r = Invoke-TripwireGit $Dir @('remote', 'get-url', 'origin')
    if (-not $r -or $r.Code -ne 0) { return '' }
    return Get-RepoSlug ([string]$r.Out).Trim()
}

function Test-ClassCPath([string]$Path, [string]$Slug, [switch]$FoldCase) {
    # Plan section 3's Class C row, as far as a path says it. Case-sensitive, as git paths are,
    # unless $FoldCase: a name a command typed on a file system that folds case names the file in
    # any case.
    $opt = if ($FoldCase) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else { [System.Text.RegularExpressions.RegexOptions]::None }
    $is = { param([string]$Pattern) [regex]::IsMatch($Path, $Pattern, $opt) }
    if ((& $is '^(scripts/hooks/|\.github/workflows/)') -or
        (& $is '^(\.claude/settings[^/]*\.json|\.pre-commit-config\.yaml)$') -or
        (& $is '(^|/)skills/(driver|empower|seat|manager|lander|builder|watchdog|special)/')) { return $true }
    if ($Slug -eq 'mefororg/messagefoundry' -and
        (& $is '^docs/(Secure_AI_Development_Standards|Secure_Development_Standards)\.md$')) { return $true }
    if ($Slug -eq 'mefororg/korus' -and (& $is '^roles/')) { return $true }
    return $false
}

function Get-ClaudeMdSections([string]$Dir, [string[]]$Rev) {
    # The numbered sections of the root CLAUDE.md a diff changes, read from a whole-file diff: a
    # line added counts under the section it lands in, a line removed under the one it left.
    $r = Invoke-TripwireGit $Dir (@('diff') + $Rev + @('--no-color', '--no-ext-diff', '--no-renames', '--no-relative', '-U100000', '--', ':(top)CLAUDE.md'))
    if (-not $r -or $r.Code -ne 0) { return $null }
    $changed = [System.Collections.Generic.HashSet[string]]::new()
    $new = 'none'; $old = 'none'; $body = $false
    foreach ($line in ([string]$r.Out).Split("`n")) {
        if (-not $body) { $body = $line.StartsWith('@@'); continue }
        if (-not $line -or $line.StartsWith('@@') -or $line.StartsWith('\')) { continue }
        $p = $line[0]
        if ($line.Substring(1) -match '^##[ \t]+(\d+)\.') {
            if ($p -ne '-') { $new = $Matches[1] }
            if ($p -ne '+') { $old = $Matches[1] }
        }
        if ($p -eq '+') { $null = $changed.Add($new) } elseif ($p -eq '-') { $null = $changed.Add($old) }
    }
    return , @($changed)
}

function Get-ClassCItems([string]$Dir, $Mode, [string]$Base, $Staged) {
    # The Class C paths, and CLAUDE.md sections, in what the commit would record against $Base, as
    # Items, a HashSet; Touched, per diff read, the repository paths behind them; and Files, the full
    # paths of the Class C files an earlier `git add`, `git rm` or `git mv` in the same command named
    # ($Staged, from Get-StagedPaths), for the act's fingerprint. $null when git cannot say what the
    # index or work tree holds; a failure reading only the staged files judges what was read.
    # Against HEAD the index is `--cached` alone, which also works on an unborn branch.
    $cached = if ($Base -eq 'HEAD') { @('--cached') } else { @('--cached', $Base) }
    $specs = [System.Collections.Generic.List[object]]::new()
    # Every tracked change is read as both the index and the work tree, the widest reading: a change
    # staged and then undone in the work tree is still in the index. That is the reading for an
    # option the hook cannot resolve; for a literal -a, which re-stages from the work tree, it is
    # the header's over-stop 14.
    if ($Mode.All) {
        $specs.Add([pscustomobject]@{ Rev = $cached; Paths = @() })
        $specs.Add([pscustomobject]@{ Rev = @($Base); Paths = @() })
    } elseif ($Mode.Paths.Count) {
        if ($Mode.Include) { $specs.Add([pscustomobject]@{ Rev = $cached; Paths = @() }) }
        $specs.Add([pscustomobject]@{ Rev = @($Base); Paths = @($Mode.Paths) })
    } else { $specs.Add([pscustomobject]@{ Rev = $cached; Paths = @() }) }
    $items = [System.Collections.Generic.HashSet[string]]::new()
    $touched = [System.Collections.Generic.List[object]]::new()
    $files = [System.Collections.Generic.List[string]]::new()
    # The origin's slug, read once and only when a path needs it.
    $repo = @{ Slug = $null; Read = $false }
    # Whether a repository path is Class C, adding what it finds to $items; a CLAUDE.md's sections
    # are read from its diff against $Rev. $null when git cannot say.
    # $Fold: the name was typed by a command, on a file system that folds case.
    $judge = {
        param([string]$Name, $Rev, [bool]$Fold = $false)
        $opt = if ($Fold) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else { [System.Text.RegularExpressions.RegexOptions]::None }
        if (-not $repo.Read -and [regex]::IsMatch($Name, '^(CLAUDE\.md|docs/Secure_|roles/)', $opt)) { $repo.Slug = Get-DirRepoSlug $Dir; $repo.Read = $true }
        if ([regex]::IsMatch($Name, '^CLAUDE\.md$', $opt) -and $repo.Slug -eq 'mefororg/messagefoundry') {
            $sections = Get-ClaudeMdSections $Dir $Rev
            if ($null -eq $sections) { return $null }
            $hit = $false
            foreach ($s in $sections) {
                if ($s -in $script:ClassCClaudeMdSections) { $null = $items.Add("CLAUDE.md section $s"); $hit = $true }
            }
            return $hit
        }
        if (Test-ClassCPath $Name ([string]$repo.Slug) -FoldCase:$Fold) { $null = $items.Add($Name); return $true }
        return $false
    }
    foreach ($spec in $specs) {
        $rev = @($spec.Rev); $paths = @($spec.Paths)
        $mine = [System.Collections.Generic.List[string]]::new()
        # --no-relative: the names are the repository's, whatever diff.relative says.
        $names = Invoke-TripwireGit $Dir (@('diff') + $rev + @('--name-only', '-z', '--no-renames', '--no-relative') + $(if ($paths.Count) { @('--') + $paths } else { @() }))
        $failed = -not $names -or $names.Code -ne 0
        if (-not $failed) {
            foreach ($path in @(([string]$names.Out).Split([char]0) | Where-Object { $_ })) {
                $hit = & $judge $path $rev
                if ($null -eq $hit) { $failed = $true; break }
                if ($hit) { $mine.Add($path) }
            }
        }
        if ($mine.Count) { $touched.Add([pscustomobject]@{ Rev = $rev; Paths = @($mine | Select-Object -Unique) }) }
        # A read that fails after an earlier one found Class C items keeps them: the commit is
        # stopped on what was read. The fingerprint reads again only the reads that succeeded, so
        # it can still give a code that does not cover the failed read (the header's bypass 10).
        if ($failed) { if ($items.Count) { break }; return $null }
    }
    $fold = [System.IO.Path]::DirectorySeparatorChar -eq '\'
    $staged = @(Get-StagedChanges $Dir $Mode @($Staged | Where-Object { $_ }))
    if ($staged.Count) {
        $mine = [System.Collections.Generic.List[string]]::new()
        foreach ($s in $staged) {
            # A removed CLAUDE.md takes every section with it, and an added one is judged by its
            # sections as the work tree holds them; one whose sections cannot be read is judged by
            # its name. Every other file is judged by its name.
            $hit = if ($s.Gone -and [regex]::IsMatch($s.Rel, '^CLAUDE\.md$', $(if ($fold) { 'IgnoreCase' } else { 'None' }))) {
                if (-not $repo.Read) { $repo.Slug = Get-DirRepoSlug $Dir; $repo.Read = $true }
                if ($repo.Slug -eq 'mefororg/messagefoundry') { $null = $items.Add('CLAUDE.md (removed whole)'); $true } else { $false }
            } else { & $judge $s.Rel @($Base) $fold }
            if ($null -eq $hit) { $null = $items.Add("$($s.Rel) (sections not read)"); $hit = $true }
            if ($hit) { $mine.Add($s.Rel); $files.Add($s.Full) }
        }
        if ($mine.Count) { $touched.Add([pscustomobject]@{ Rev = @($Base); Paths = @($mine | Select-Object -Unique) }) }
    }
    return [pscustomobject]@{ Items = $items; Touched = $touched; Files = $files }
}

function Get-StagedChanges([string]$Dir, $Mode, $Staged) {
    # Of the files an earlier add, rm or mv named, those the commit in $Dir may record: in its
    # repository, and named by the commit's own paths where it names any (git commits only those).
    # Each is @{ Full; Rel; Gone }. A file as HEAD has it is kept too, because the same command may
    # write it before the add runs, which the hook cannot see. None is returned when the repository
    # root cannot be read.
    if (-not @($Staged).Count) { return @() }
    $top = Invoke-TripwireGit $Dir @('rev-parse', '--show-toplevel')
    if (-not $top -or $top.Code -ne 0) {
        [Console]::Error.WriteLine('afk-tripwire: the Class C path tripwire could not read the repository root, so it did not judge the files added earlier in the command')
        return @()
    }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $root = [System.IO.Path]::GetFullPath(([string]$top.Out).Trim()).TrimEnd('\', '/') + $sep
    $cmp = if ($sep -eq '\') { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    # A commit that names paths, without --include, records only those.
    $limits = if ($Mode.Paths.Count -and -not $Mode.Include -and -not $Mode.All) {
        @($Mode.Paths | ForEach-Object { if ($_ -match '[*?\[]' -or $_.StartsWith(':')) { '*' } else { Resolve-TripwirePath $Dir $_ } })
    }
    $kept = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($s in @($Staged)) {
        if (-not $s.Full.StartsWith($root, $cmp) -or -not $seen.Add("$($s.Full)|$($s.Gone)")) { continue }
        if ($limits -and -not @($limits | Where-Object { $_ -eq '*' -or ($_ -and ($s.Full.Equals($_, $cmp) -or $s.Full.StartsWith($_.TrimEnd('\', '/') + $sep, $cmp))) }).Count) { continue }
        $kept.Add([pscustomobject]@{ Full = $s.Full; Rel = $s.Full.Substring($root.Length).Replace('\', '/'); Gone = [bool]$s.Gone })
    }
    return $kept.ToArray()
}

function Get-ClassCFingerprint([string]$Dir, [string]$GitDir, $Touched, $Files) {
    # What the stopped commit is, exactly, for its approval code: the repository, HEAD, the full
    # diff of every Class C path it would record, and the content of each Class C file staged earlier
    # in the same command. Another commit, or other content at those paths, gives another code, at
    # least where every read this act needed succeeded. $null when a diff read fails, a file
    # cannot be read, or the HEAD read times out or cannot start: the act then gets no code and
    # stays stopped. A HEAD read git answers with an error, as on an unborn branch, does not give
    # $null: HEAD is then left out (the header's bypass 10).
    $head = Invoke-TripwireGit $Dir @('rev-parse', '-q', '--verify', 'HEAD')
    if (-not $head) { return $null }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append($GitDir).Append("`n").Append(([string]$head.Out).Trim()).Append("`n")
    foreach ($t in $Touched) {
        $specs = @($t.Paths | ForEach-Object { ":(top,literal)$_" })
        $d = Invoke-TripwireGit $Dir (@('diff') + @($t.Rev) + @('--binary', '--full-index', '--no-color', '--no-ext-diff',
                '--no-renames', '--no-relative', '--') + $specs)
        if (-not $d -or $d.Code -ne 0) { return $null }
        $null = $sb.Append((@($t.Rev) -join ' ')).Append([char]0).Append([string]$d.Out).Append([char]0)
    }
    $unique = @($Files | Select-Object -Unique)
    if (-not $unique.Count) { return $sb.ToString() }
    # A file a `git rm` named may be gone; that is content too. Another process may be writing it.
    # The reads share the file system budget: past it the act gets no code, as for a failed read.
    try {
        $read = Invoke-TripwireBoundedRead @'
param([string[]]$Files)
foreach ($f in $Files) {
    if (-not [System.IO.File]::Exists($f)) { 'missing'; continue }
    $fs = [System.IO.FileStream]::new($f, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
    try { [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($fs)) } finally { $fs.Dispose() }
}
'@ @(, [string[]]$unique)
    } catch { return $null }
    if (-not $read.Done -or @($read.Value).Count -ne $unique.Count) { return $null }
    for ($i = 0; $i -lt $unique.Count; $i++) {
        $null = $sb.Append($unique[$i]).Append([char]0).Append([string]$read.Value[$i]).Append([char]0)
    }
    return $sb.ToString()
}

function Get-ClassCBase([string]$Dir) {
    # What the commit's diff is taken against, Base, with the repository's git directory, GitDir:
    # HEAD, or, while a merge, cherry-pick or revert is in progress, the tree git makes by itself
    # (`merge-tree`). What git applied cleanly, from either side, is then not this commit's diff; a
    # conflict resolution, an edit slipped in, or a change dropped from the other side is. $null when
    # git cannot say.
    $gitDir = Invoke-TripwireGit $Dir @('rev-parse', '--absolute-git-dir')
    if (-not $gitDir -or $gitDir.Code -ne 0) { return $null }
    $gd = ([string]$gitDir.Out).Trim()
    $args3 = $null
    foreach ($ref in @('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD')) {
        $file = [System.IO.Path]::Combine($gd, $ref)
        # Past the file system budget, git's answer is unknown, and ProbeTimedOut stops the commit.
        if (-not (Test-TripwireExists $file -OnTimeout $true)) { continue }
        $read = Invoke-TripwireBoundedRead 'param($f) [System.IO.File]::ReadAllText($f)' @($file)
        if (-not $read.Done) { return $null }
        $oid = (([string]$read.Value[0]).Split("`n")[0]).Trim()
        if ($oid -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') { return $null }
        $args3 = switch ($ref) {
            'MERGE_HEAD' { @('merge-tree', '--write-tree', 'HEAD', $oid) }
            'CHERRY_PICK_HEAD' { @('merge-tree', '--write-tree', '--merge-base', "$oid^", 'HEAD', $oid) }
            'REVERT_HEAD' { @('merge-tree', '--write-tree', '--merge-base', $oid, 'HEAD', "$oid^") }
        }
        break
    }
    if (-not $args3) { return [pscustomobject]@{ Base = 'HEAD'; GitDir = $gd } }
    # Exit 1 is a merge with conflicts, whose tree still comes first.
    $tree = Invoke-TripwireGit $Dir $args3
    if (-not $tree -or $tree.Code -gt 1) { return $null }
    $treeOid = ([string]$tree.Out).Split("`n")[0].Trim()
    if ($treeOid -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') { return $null }
    return [pscustomobject]@{ Base = $treeOid; GitDir = $gd }
}

function Get-ClassCChanges([string]$Dir, $CommitArgs, $Staged, [switch]$NoFingerprint) {
    # What a `git commit` in $Dir would record of Class C: Items, the paths and sections, sorted, and
    # Fingerprint, the act for its approval code ($null when git cannot give one). $Staged is the
    # files an earlier `git add`, `git rm` or `git mv` in the same command named. $null when git
    # cannot say what the commit records.
    $mode = Get-CommitMode $CommitArgs
    if ($mode.Dry) { return [pscustomobject]@{ Items = @(); Fingerprint = $null } }
    if ($mode.Unknown) { return $null }
    $base = Get-ClassCBase $Dir
    if (-not $base) { return $null }
    $found = Get-ClassCItems $Dir $mode $base.Base $Staged
    if ($null -eq $found) { return $null }
    $items = @($found.Items | Sort-Object)
    $print = if ($items.Count -and -not $NoFingerprint) { Get-ClassCFingerprint $Dir $base.GitDir $found.Touched $found.Files }
    return [pscustomobject]@{ Items = $items; Fingerprint = $print }
}

function Get-MergeAct($Argv) {
    # A merge onto a base branch: `gh pr merge` (not --disable-auto, which takes one back), or
    # `gh api -X PUT .../pulls/<n>/merge`. Repo is the repository named, or '' for gh's default, the
    # directory's own. A GraphQL merge mutation names no repository, so it is not read.
    $words = @($Argv | ForEach-Object { $_.T })
    if ($words.Count -ge 2 -and $words[0] -ceq 'pr' -and $words[1] -ceq 'merge') {
        if ($words -ccontains '--disable-auto') { return $null }
        $repo = ''
        for ($p = 2; $p -lt $words.Count; $p++) {
            $w = $words[$p]
            if ($w -cin @('-R', '--repo') -and $p + 1 -lt $words.Count) { $repo = $words[$p + 1] }
            elseif ($w -cmatch '^--repo=(.+)$') { $repo = $Matches[1] }
            elseif ($w -match '^https://github\.com/([^/\s]+/[^/\s]+)/pull/\d+') { $repo = $Matches[1] }
        }
        return [pscustomobject]@{ What = 'gh pr merge'; Repo = $repo; Act = ($words -join ' ') }
    }
    if ($words.Count -ge 2 -and $words[0] -ceq 'api') {
        $put = $false
        $repo = ''
        for ($p = 1; $p -lt $words.Count; $p++) {
            $w = $words[$p]
            if ($w -cin @('-X', '--method') -and $p + 1 -lt $words.Count) { if ($words[$p + 1] -eq 'PUT') { $put = $true } }
            elseif ($w -match '^(-X|--method=)PUT$') { $put = $true }
            elseif ($w -match '^/?repos/([^/\s]+/[^/\s]+)/pulls/\d+/merge/?$') { $repo = $Matches[1] }
        }
        if ($put -and $repo) { return [pscustomobject]@{ What = 'gh api pulls merge'; Repo = $repo; Act = ($words -join ' ') } }
    }
    return $null
}

function ConvertTo-TripwireUtc($Value) {
    # ConvertFrom-Json may already have made a DateTime; a string with no offset is read as UTC.
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [System.DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc)
    }
    if (-not ($Value -is [string]) -or -not $Value) { return $null }
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

function Get-MainRed([datetime]$Now) {
    # @{ Repo; Since } when this clone's PR-state cache, under 30 minutes old, says main has read red
    # for more than two hours; $null otherwise, unread included. The cache is the engine clone's,
    # found from this script's own location, as the coordination scripts find theirs.
    $r = Invoke-TripwireGit $PSScriptRoot @('rev-parse', '--path-format=absolute', '--git-common-dir')
    if (-not $r -or $r.Code -ne 0) { return $null }
    $file = [System.IO.Path]::Combine(([string]$r.Out).Trim(), 'mefor-coord', 'pr-state.json')
    # Past the file system budget, ProbeTimedOut stops every merge act in the call.
    if (-not (Test-TripwireExists $file -OnTimeout $false)) { return $null }
    $read = Invoke-TripwireBoundedRead 'param($f) [System.IO.File]::ReadAllText($f)' @($file)
    if (-not $read.Done) { return $null }
    $doc = [string]$read.Value[0] | ConvertFrom-Json
    if ((Get-TripwireProp $doc 'schemaVersion') -ne 1) { return $null }
    $repo = Get-RepoSlug ([string](Get-TripwireProp $doc 'repo'))
    $data = Get-TripwireProp $doc 'data'
    $fetched = ConvertTo-TripwireUtc (Get-TripwireProp $data 'fetchedAt')
    $since = ConvertTo-TripwireUtc (Get-TripwireProp $data 'mainRedSince')
    if (-not $repo -or -not $fetched -or -not $since) { return $null }
    $age = $Now - $fetched
    if ($age -gt [TimeSpan]::FromMinutes(30) -or $age -lt [TimeSpan]::FromMinutes(-5)) { return $null }
    if ($since -gt $fetched -or ($Now - $since) -le [TimeSpan]::FromHours(2)) { return $null }
    return [pscustomobject]@{ Repo = $repo; Since = $since }
}

function Get-TripwireKey($Table, [string]$Name) {
    # A transcript line's field, by its exact name. Lines are read with -AsHashtable because a line
    # may carry two keys that differ only in case, which plain ConvertFrom-Json refuses.
    if ($Table -is [System.Collections.IDictionary] -and $Table.Contains($Name)) { return $Table[$Name] }
    return $null
}

function ConvertFrom-TranscriptLine([string]$Line) {
    try { return ($Line | ConvertFrom-Json -AsHashtable) } catch { return $null }
}

function Get-OwnerTurnText([string]$Line) {
    # The text of a transcript line that is a turn from the session's own chat, or $null: a user
    # entry that is not a tool result, a meta entry (a skill body, a hook's feedback, a peer's
    # message), a compact summary or a sidechain entry (a subagent's brief), and whose origin, where
    # the entry names one, is human. An entry with no origin counts unless its text opens with a tag,
    # the shape of an injected event (`<ci-monitor-event>`, `<task-notification>`,
    # `<system-reminder>`); at least an app notice with no origin passes that test too. An owner's
    # AskUserQuestion answer is a tool result, so it is not a turn here.
    $o = ConvertFrom-TranscriptLine $Line
    if ((Get-TripwireKey $o 'type') -ne 'user') { return $null }
    foreach ($flag in @('isMeta', 'isCompactSummary', 'isSidechain')) { if ((Get-TripwireKey $o $flag) -eq $true) { return $null } }
    $origin = Get-TripwireKey $o 'origin'
    if ($null -ne $origin -and (Get-TripwireKey $origin 'kind') -ne 'human') { return $null }
    $content = Get-TripwireKey (Get-TripwireKey $o 'message') 'content'
    $text = if ($content -is [string]) { $content } else {
        $blocks = @($content | Where-Object { $null -ne $_ })
        if (@($blocks | Where-Object { (Get-TripwireKey $_ 'type') -eq 'tool_result' }).Count) { return $null }
        @($blocks | Where-Object { (Get-TripwireKey $_ 'type') -eq 'text' } | ForEach-Object { [string](Get-TripwireKey $_ 'text') }) -join "`n"
    }
    if (-not $text) { return $null }
    if ($null -eq $origin -and $text.TrimStart() -match '^<[A-Za-z][\w-]*[\s/>]') { return $null }
    return $text
}

function Test-UserEntryShape([string]$Line) {
    # The cheap test before a parse: most lines are not user entries, and a tool result is never a turn.
    return ($Line -match '[,{]"type"\s*:\s*"user"' -and -not $Line.Contains('"tool_use_id"'))
}

function Test-OwnerTurnLine([string]$Line) {
    return ((Test-UserEntryShape $Line) -and $null -ne (Get-OwnerTurnText $Line))
}

function Read-TranscriptTail($Payload) {
    # The last 4 MiB of the calling session's transcript, as whole lines (a tail that starts mid-line
    # drops that line), with its text; $null when the payload names no transcript that exists. An
    # I/O failure throws.
    $path = Get-TripwireTranscript $Payload
    if (-not $path -or -not [System.IO.File]::Exists($path)) { return $null }
    $fs = [System.IO.FileStream]::new($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
    try {
        $start = [Math]::Max([long]0, $fs.Length - $script:TranscriptTailBytes)
        $null = $fs.Seek($start, [System.IO.SeekOrigin]::Begin)
        $buf = [byte[]]::new($fs.Length - $start)
        $read = 0
        while ($read -lt $buf.Length) {
            $got = $fs.Read($buf, $read, $buf.Length - $read)
            if ($got -le 0) { break }
            $read += $got
        }
    } finally {
        $fs.Dispose()
    }
    # Split into lines only by a reader that needs them; First skips a partial first line.
    return [pscustomobject]@{ Text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read); First = [int]($start -gt 0) }
}

function Get-ApprovalCode([string]$Act) {
    # Ten hex digits naming one stopped act; the owner's turn approves an act by naming its code.
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Act))
    return ([Convert]::ToHexString($hash).Substring(0, 10)).ToLowerInvariant()
}

function Get-OwnerApprovals($Tail) {
    # The approval codes in the session's MOST RECENT owner turn, as a HashSet: each
    # `MEFOR-CLASS-C-OWNER-OK <code>` there approves every stopped act with that code. A code in
    # an older owner turn while a later one parses, in any entry Get-OwnerTurnText does not take for
    # a turn (at least a meta, sidechain or non-human entry, an untagged-origin one opening with a
    # tag, a tool result, the agent's own text or command), or in no turn within the tail read,
    # approves nothing. A line that does not parse, or that is
    # not a turn (no text, or no origin and a leading tag), is passed over, however many there are,
    # so an earlier owner turn is then read as the most recent.
    $codes = [System.Collections.Generic.HashSet[string]]::new()
    if (-not $Tail) { return , $codes }
    $lines = $Tail.Text.Split("`n")
    for ($i = $lines.Count - 1; $i -ge $Tail.First; $i--) {
        $l = $lines[$i]
        # The cheap test, then one parse.
        if (-not (Test-UserEntryShape $l)) { continue }
        $text = Get-OwnerTurnText $l
        if ($null -eq $text) { continue }
        foreach ($m in [regex]::Matches($text, "(?<![\w-])$($script:OwnerMarker)[ \t:]+([0-9A-Fa-f]{10})(?![0-9A-Fa-f])")) {
            $null = $codes.Add($m.Groups[1].Value.ToLowerInvariant())
        }
        break
    }
    return , $codes
}

function Test-SubagentPayload($Payload) {
    # True when the payload names a subagent: an agent_id, of any form, that reads as a non-empty
    # string, or an agent transcript path. Such a call's stopped act is approved by nothing.
    return [bool]([string](Get-TripwireProp $Payload 'agent_id') -or [string](Get-TripwireProp $Payload 'agent_transcript_path'))
}

function Get-TripwireTranscript($Payload) {
    # The transcript the same-denial count reads: the session's making the call. A subagent's entries
    # are in their own file, <session dir>/subagents/agent-<id>.jsonl beside the session's; which of
    # these a PreToolUse payload carries for a subagent is NOT MEASURED here, so each is tried in
    # turn. The approvals never read this for a subagent (Test-SubagentPayload): falling back to the
    # session's own transcript would let the parent's owner turn approve the subagent's act.
    $session = [string](Get-TripwireProp $Payload 'transcript_path')
    $agent = [string](Get-TripwireProp $Payload 'agent_id')
    if ($session -and $agent -match '^[\w-]+$') {
        $dir = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($session),
            [System.IO.Path]::GetFileNameWithoutExtension($session), 'subagents')
        $own = [System.IO.Path]::Combine($dir, "agent-$agent.jsonl")
        if ([System.IO.File]::Exists($own)) { return $own }
    }
    $named = [string](Get-TripwireProp $Payload 'agent_transcript_path')
    if ($named) { return $named }
    return $session
}

function Get-RepeatedDenialCount($Tail, [string]$Tool, [string]$Command) {
    # How many times in a row this call was denied: its tool and its command text, both less a
    # trailing marker comment and trailing white space, read from Read-TranscriptTail's tail.
    # A run of the call that went ahead, or an owner turn, starts the count again. 0 when that cannot
    # be read. A hook's denial neither counts nor resets: guards here refuse on state that changes
    # (a time budget, another session's files), and a retry once it changes is not the same denial.
    if (-not $Tail) { return 0 }
    $text = $Tail.Text
    $want = Remove-OwnerMarker $Command
    # Most transcripts hold no denial, or not of this call, so most calls stop at one of these. The
    # second looks for the command as JSON spells it, without its closing quote, so a copy that ends
    # in the marker or white space still passes; the parse below decides.
    if ($text -notmatch '"decision"\s*:\s*"reject"') { return 0 }
    $spelled = ($want | ConvertTo-Json -Compress)
    if (-not $want -or -not $text.Contains($spelled.Substring(0, $spelled.Length - 1))) { return 0 }
    $lines = $text.Split("`n")
    $ids = [System.Collections.Generic.HashSet[string]]::new()
    $count = 0
    for ($i = $Tail.First; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if ($l.Contains('"tool_use"') -and -not $l.Contains('"tool_use_id"')) {
            $a = ConvertFrom-TranscriptLine $l
            foreach ($use in @(@(Get-TripwireKey (Get-TripwireKey $a 'message') 'content') | Where-Object { (Get-TripwireKey $_ 'type') -eq 'tool_use' })) {
                if ((Get-TripwireKey $use 'name') -ceq $Tool -and
                    (Remove-OwnerMarker ([string](Get-TripwireKey (Get-TripwireKey $use 'input') 'command'))) -ceq $want) {
                    $null = $ids.Add([string](Get-TripwireKey $use 'id'))
                }
            }
        } elseif ($ids.Count -and $l.Contains('"tool_use_id"')) {
            $o = ConvertFrom-TranscriptLine $l
            foreach ($res in @(@(Get-TripwireKey (Get-TripwireKey $o 'message') 'content') | Where-Object { (Get-TripwireKey $_ 'type') -eq 'tool_result' })) {
                if (-not $ids.Contains([string](Get-TripwireKey $res 'tool_use_id'))) { continue }
                $decision = Get-TripwireKey $o 'permissionDecision'
                if ((Get-TripwireKey $decision 'decision') -ne 'reject') { $count = 0 }
                elseif ((Get-TripwireKey $decision 'source') -ne 'hook') { $count++ }
            }
        } elseif ($count -and (Test-OwnerTurnLine $l)) {
            $count = 0
        }
    }
    return $count
}

function Write-TripwireAnswer([hashtable]$Fields) {
    # The PreToolUse answer: a deny, or context only.
    $out = [ordered]@{ hookEventName = 'PreToolUse' }
    foreach ($k in $Fields.Keys) { $out[$k] = $Fields[$k] }
    [Console]::Out.Write(([pscustomobject]@{ hookSpecificOutput = [pscustomobject]$out } | ConvertTo-Json -Compress -Depth 4))
}

function Get-StopDialect([string]$Text, [string]$Shell) {
    # The reading a stop is taken from: the shell's own where it differs from the literal one.
    if (@(Get-TripwireDialects $Text $Shell) -contains $Shell) { return $Shell }
    return 'literal'
}

function Remove-TrailingOwnerMarker([string]$Command) {
    # The command less a marker comment that ends it, and less trailing white space. Only the very
    # end is cut, never text inside quotes or before another line, so two commands that differ
    # anywhere else keep their own codes.
    return ([regex]::Replace($Command, "[ \t]+#[ \t]*$($script:OwnerMarker)(?![\w-])[^\r\n'`"]*\s*\z", '')).TrimEnd()
}

function Remove-OwnerMarker([string]$Command) {
    # The command as it was before the marker was added, to match against its earlier denials.
    return ([regex]::Replace($Command, "(?m)[ \t]*#[ \t]*$($script:OwnerMarker)(?![\w-]).*$", '')).TrimEnd()
}

try {
    $raw = [Console]::In.ReadToEnd()
    if (-not $raw) { exit 0 }
    $j = $raw | ConvertFrom-Json
    $input_ = $j.PSObject.Properties['tool_input']
    if (-not $input_) { exit 0 }
    $cmdProp = $input_.Value.PSObject.Properties['command']
    if (-not $cmdProp) { exit 0 }
    $command = [string]$cmdProp.Value
    $hits = [System.Collections.Generic.List[string]]::new()
    # The stopping tripwires: one entry per stopped act, with what the session is told (Text), what
    # the record says (Note) and its approval code (Code, $null when none could be computed). A
    # record names the acts and paths, never the command text, which can carry a secret.
    $stops = [System.Collections.Generic.List[object]]::new()
    # $NoCode says why an act with no code cannot be approved, in the deny reason.
    $addStop = {
        param([string]$Text, [string]$Note, [string]$Act, [string]$NoCode = 'git could not fingerprint this act, so nothing here can approve it')
        $code = if ($Act) { Get-ApprovalCode $Act } else { $null }
        if ($code -and @($stops | Where-Object { $_.Code -eq $code }).Count) { return }
        $stops.Add([pscustomobject]@{ Text = $Text; Note = $Note; Code = $code; NoCode = $NoCode })
    }
    $toolProp = $j.PSObject.Properties['tool_name']
    $toolName = if ($toolProp) { [string]$toolProp.Value } else { '' }
    $shell = if ($toolName -eq 'Bash') { 'bash' } elseif ($toolName -eq 'PowerShell') { 'pwsh' } else { '' }

    # The transcript, read once: the same-denial tripwire and the owner's approvals both need it.
    $tail = $null
    $tailError = ''
    try { $tail = Read-TranscriptTail $j } catch { $tailError = $_.Exception.Message }

    # The same denial twice, on every call: any command can be denied.
    try {
        if ($tailError) { throw $tailError }
        $denied = Get-RepeatedDenialCount $tail $toolName $command
        if ($denied -ge 2) {
            # No approval code: any owner turn starts the count again, so a code would only ever be
            # read in a later round, where it would release that round's repeats too (BACKLOG #4408).
            & $addStop ("this exact $toolName command was denied $denied times in a row since the last turn in your own chat. " +
                'The same permission denial twice is a Class C tripwire, so no further attempt at it runs; a ' +
                'different command that routes around the denial is the same act') `
                "the same $toolName denial twice ($denied since the last owner turn)" '' `
                ('a repeated denial takes no approval code: only a new turn of the owner''s own in this chat ' +
                'starts its count again')
        }
    } catch {
        # Unreadable transcript: fail open, as the rest of this hook does, and say so.
        [Console]::Error.WriteLine("afk-tripwire: the same-denial tripwire could not read the transcript, so it stopped nothing: $($_.Exception.Message)")
    }

    # Every other hit needs one of these words, so most shell calls stop here without being tokenised.
    if ($command -match '\bgit\b|\bgh\b|remove\.ps1|claim\.ps1|AllowOrphanedAllocations|MEFOR_AFK_KILL|SKIP=') {
        $cwdProp = $j.PSObject.Properties['cwd']
        $cwd = if ($cwdProp -and (Test-TripwireExists ([string]$cwdProp.Value) -Directory -OnTimeout $true)) { [string]$cwdProp.Value } else { (Get-Location).ProviderPath }
        $found = [pscustomobject]@{
            Commits = [System.Collections.Generic.List[object]]::new()
            Merges  = [System.Collections.Generic.List[object]]::new()
            # Files an earlier `git add`, `git rm` or `git mv` in the command named.
            Staged  = [System.Collections.Generic.List[object]]::new()
            # The commits and merge acts only a reading the stops are not taken from saw: each is
            # judged as a stop's would be, and a hit is recorded, not stopped.
            Seen       = [System.Collections.Generic.List[object]]::new()
            SeenMerges = [System.Collections.Generic.List[object]]::new()
        }
        Find-Tripwires $command 0 $hits $shell $cwd $found

        # A diff touching Class C paths, judged once per commit the readings found: first the
        # commits the stop readings saw, which are stopped, then those only another reading saw,
        # which are recorded.
        $judged = [System.Collections.Generic.HashSet[string]]::new()
        # The command as the act's code reads it: less a trailing marker comment and trailing white
        # space, so a session that repeats the approved command with the marker still matches it.
        $actText = Remove-TrailingOwnerMarker $command
        $elsewhere = ' (in a reading of the text the stops are not taken from, so recorded and not stopped)'
        foreach ($pass in @([pscustomobject]@{ List = $found.Commits; Stop = $true }, [pscustomobject]@{ List = $found.Seen; Stop = $false })) {
            foreach ($c in $pass.List) {
                # A dry run records nothing, in a moved repository too.
                if ($c.Moved -and (Get-CommitMode $c.Args).Dry) { continue }
                if ($c.Moved) {
                    # Another reading's words for a commit the stop already took differ where the
                    # text holds an escape, so any moved commit stopped covers the others' record.
                    if (-not $pass.Stop) {
                        if (-not $judged.Contains('moved') -and $judged.Add("moved|$($c.Words)")) { $hits.Add("git commit in a moved repository, work tree or index$elsewhere") }
                        continue
                    }
                    $null = $judged.Add('moved')
                    # The repository, work tree or index the commit uses is one this hook cannot read,
                    # so it cannot tell whether the diff touches a Class C path. The code is the
                    # command's own text, with no repository, HEAD or index, so an approval releases
                    # this text anywhere, with any content (the header's bypass 6).
                    & $addStop ('a commit whose repository, work tree or index the command moves (GIT_DIR, GIT_WORK_TREE, ' +
                        'GIT_INDEX_FILE or GIT_COMMON_DIR given a value, or --git-dir, --work-tree or --bare), where this ' +
                        'hook cannot read whether its diff touches a Class C path, so the commit did not run') `
                        'git commit in a moved repository, work tree or index' "moved|$actText"
                    continue
                }
                $key = "$($c.Dir)|$($c.Words)|$(@($c.Staged | ForEach-Object { "$($_.Full)>$($_.Gone)" }) -join [char]1)"
                if (-not $c.Dir -or -not $judged.Add($key)) { continue }
                # A record-only judgement needs no approval code, so it reads no fingerprint.
                try { $change = Get-ClassCChanges $c.Dir $c.Args @($c.Staged) -NoFingerprint:(-not $pass.Stop) } catch {
                    $change = $null
                    [Console]::Error.WriteLine("afk-tripwire: the Class C path tripwire could not judge a commit, so it stopped nothing: $($_.Exception.Message)")
                }
                if ($change -and @($change.Items).Count) {
                    $list = @($change.Items) -join ', '
                    # The same commit as another reading's words, judged to the same paths in the same
                    # directory, is the stop already taken, not a second act.
                    if (-not $pass.Stop) {
                        if ($judged.Add("items|$($c.Dir)|$list")) { $hits.Add("git commit touching Class C paths: $list$elsewhere") }
                        continue
                    }
                    $null = $judged.Add("items|$($c.Dir)|$list")
                    # With no fingerprint the act gets no code, so nothing can approve it. The commit's
                    # own words and the whole command text are in the act, so another flag (--no-verify,
                    # --amend, another message on the command line, a global option), or another command
                    # around the commit (one that writes a file before it is added), is another act. A
                    # message read from elsewhere (-F, for one) is in it only as the command's words.
                    $act = if ($change.Fingerprint) { "commit|$list|$($change.Fingerprint)|$($c.Words)|$actText" } else { '' }
                    & $addStop ("a commit whose diff touches Class C paths: $list. A diff touching a Class C path is a Class C " +
                        'tripwire, so the commit did not run') "git commit touching Class C paths: $list" $act
                }
            }
            if ($pass.Stop) {
                # main red for more than two hours, judged against each merge act's repository.
                $red = $null
                $before = $script:ProbeTimedOut
                $script:ProbeTimedOut = $false
                if ($found.Merges.Count -or $found.SeenMerges.Count) {
                    try { $red = Get-MainRed ([DateTime]::UtcNow) } catch {
                        [Console]::Error.WriteLine("afk-tripwire: the red-main tripwire could not read its cache, so it stopped nothing: $($_.Exception.Message)")
                    }
                }
                # Only a cache read that ran out of time leaves a merge unjudged.
                $redTimedOut = $script:ProbeTimedOut
                $script:ProbeTimedOut = $before -or $redTimedOut
                $mergeTarget = { param($m) if ($m.Repo) { Get-RepoSlug $m.Repo } elseif ($m.Dir) { Get-DirRepoSlug $m.Dir } else { '' } }
                foreach ($m in @(if ($red) { $found.Merges })) {
                    $target = & $mergeTarget $m
                    if ($target -and $target -eq $red.Repo) {
                        $at = $red.Since.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                        & $addStop ("a merge ($($m.What)) onto $target, whose main has read red since $at, more than two hours. " +
                            '`main` red for more than two hours is a Class C tripwire, so the merge did not run') `
                            "$($m.What) onto $target with main red since $at" "merge|$target|$($m.Act)|$at"
                    }
                }
                # A file system check that ran out of its budget stops the call's commits, and a
                # PR-state cache read that did its merges: a check that did not answer in time stops,
                # it never passes. An over-stop wherever the check would have answered for a path
                # the commit never records.
                $judgedActs = @($found.Commits | Where-Object { -not (Get-CommitMode $_.Args).Dry }).Count
                if (($script:ProbeTimedOut -and $judgedActs) -or ($redTimedOut -and $found.Merges.Count)) {
                    & $addStop ('a commit or merge this hook could not judge, because a file system check it makes ran out of its ' +
                        "$($script:ProbeBudgetMs / 1000)-second budget (a path on a share that does not answer, for one), " +
                        'so the call did not run') 'a commit or merge left unjudged by a file system check out of time' '' `
                        'a file system check ran out of time, so nothing here can approve it'
                }
                continue
            }
            foreach ($m in @(if ($red) { $found.SeenMerges })) {
                $target = & $mergeTarget $m
                if ($target -and $target -eq $red.Repo) { $hits.Add("$($m.What) onto $target with main red$elsewhere") }
            }
            if ($script:ProbeTimedOut -and ($found.Seen.Count -or $found.SeenMerges.Count)) {
                $hits.Add("a commit or merge left unjudged by a file system check out of time$elsewhere")
            }
        }
    }
    if (-not $hits.Count -and -not $stops.Count) { exit 0 }
    $what = (@($hits | Select-Object -Unique) -join ', ')

    # Each stopped act runs only when the owner's most recent turn in this chat names its own code.
    # A transcript that cannot be read at all approves nothing: the stops were judged from git and
    # the cache, not from it, so failing open here would turn an unreadable file into an approval.
    $approved = [System.Collections.Generic.HashSet[string]]::new()
    # A subagent's call reads no approval at all: its own transcript holds no owner turn, and the
    # session's transcript, which the denial count may fall back to, holds the parent's.
    $subagent = Test-SubagentPayload $j
    if ($stops.Count -and -not $subagent) {
        try {
            if ($tailError) { throw $tailError }
            if (-not $tail) { throw 'the payload names no transcript that exists' }
            $approved = Get-OwnerApprovals $tail
        } catch {
            [Console]::Error.WriteLine("afk-tripwire: the transcript could not be read, so no owner approval was found and every stopped act stays stopped: $($_.Exception.Message)")
        }
    }
    $open = @($stops | Where-Object { -not $_.Code -or -not $approved.Contains($_.Code) })
    $released = $stops.Count -gt 0 -and $open.Count -eq 0

    $sidProp = $j.PSObject.Properties['session_id']
    $sid = if ($sidProp) { [string]$sidProp.Value } else { '' }
    if ($env:CLAUDE_CODE_REMOTE -eq 'true') {
        $logged = 'Not recorded here: a cloud session keeps no decision log, so your Manager logs it.'
    } else {
        try {
            $decision = Join-Path (Split-Path -Parent $PSScriptRoot) 'coord/decision.ps1'
            $tool = if ($toolProp) { $toolName } else { 'shell' }
            $notes = @($stops | ForEach-Object { if ($_.Code) { "$($_.Note) (code $($_.Code))" } else { $_.Note } })
            $parts = @($notes + @(if ($what) { "carried: $what" }))
            $outcome = if (-not $stops.Count) { 'detected' } elseif ($released) { 'owner-approved' } else { 'stopped' }
            # The outcome leads the note, because the digest prints the note and not the outcome.
            $lead = switch ($outcome) { 'stopped' { 'STOPPED' } 'owner-approved' { "RAN UNDER THE OWNER'S APPROVAL" } default { 'detected' } }
            # A child process with a deadline: the header says a seat registry on a share can hang
            # decision.ps1, and a hook that times out lets a stopped command run. The deadline is
            # the dispatcher's budget less 5 seconds to answer in, never later.
            $recordEnds = if ($script:ProcessStart) { $script:ProcessStart.AddSeconds($script:RecordEndsAfterStart) }
            else { [DateTime]::UtcNow.AddSeconds($script:RecordSeconds) }
            $run = Invoke-TripwireProcess ([Environment]::ProcessPath) @('-NoProfile', '-NonInteractive', '-File', $decision,
                '-Log', '-Kind', 'tripwire', '-Class', 'C', '-Session', $sid, '-NoPost', '-Outcome', $outcome,
                '-Note', "$lead, $tool command: $($parts -join '; ')") $recordEnds
            $out = if ($run) { @(([string]$run.Out) -split "\r?\n") } else { @() }
            $id = @($out | Where-Object { $_ -match '^LOGGED (\S+)' } | ForEach-Object { $Matches[1] })
            $logged = if ($id) { "Recorded as tripwire $($id[0]) in the decision log." }
            elseif (-not $run) { 'Not recorded: decision.ps1 did not finish within the time the hook has left.' }
            else { 'Not recorded: decision.ps1 wrote no record.' }
        } catch {
            $logged = "Not recorded: $($_.Exception.Message)"
        }
    }

    if ($open.Count) {
        $also = if ($what) { " It also carries $what, which is Class C as well." } else { '' }
        $each = @($open | ForEach-Object {
                if ($_.Code) { "$($_.Text) (approval code $($_.Code))" }
                else { "$($_.Text) (no approval code: $($_.NoCode))" }
            })
        $sub = if ($subagent) { ' This call came from a subagent, and nothing approves a subagent''s stopped act.' } else { '' }
        $reason = "AFK TRIPWIRE (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4) STOPPED THIS CALL: $($each -join '; and ')." +
            "$also Do not route around it. Take it to the owner in the Class C bundle: a Builder stops and puts it in " +
            'its report; a Manager asks the owner; the Lander and the Watchdog put it in their table. A stopped act ' +
            "with an approval code is approved by the owner's own most recent turn in this chat, naming its code " +
            "after $($script:OwnerMarker). This hook reads codes only from the transcript entry it takes for that turn, " +
            "so at least an AskUserQuestion answer, a subagent's brief and the command itself approve nothing.$sub $logged"
        Write-TripwireAnswer @{ permissionDecision = 'deny'; permissionDecisionReason = $reason }
        exit 0
    }
    if ($released) {
        $ran = @($stops | ForEach-Object { "$($_.Text) (approval code $($_.Code))" }) -join '; and '
        $context = "AFK TRIPWIRE (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4): this call ran because the owner's most " +
            "recent turn in this chat approved each act it would have stopped: $ran. $logged"
        if ($what) { $context += " It also carries $what." }
        Write-TripwireAnswer @{ additionalContext = $context }
        exit 0
    }
    # CLAUDE.md section 5 gives a session two of these acts as its own, so name them only on a hit
    # that could be one of them; any other hit keeps the plain Class C advice.
    $narrow = ''
    if ($hits -contains 'git push --force' -or $hits -contains 'remove.ps1 -Force') {
        $narrow = 'Two narrow cases are yours, only while the kill switch reads off and every condition holds: ' +
            'a force-push of your own unshared branch (CLAUDE.md section 5), and a cache-only remove.ps1 ' +
            '-Force on your own worktree (docs\WORKTREES.md, "Remove one"). This record stands either way. '
    }
    $context = "AFK TRIPWIRE (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4): this command carries $what. " +
        'Under the AFK-autonomy plan that makes it a Class C act. This hook does not block it, but do not ' +
        'run it on your own judgment: stop, and bring it to the owner in the Class C bundle, unless the ' +
        "owner asked for exactly this in your own chat. $narrow$logged"
    Write-TripwireAnswer @{ additionalContext = $context }
    exit 0
} catch {
    # Fail open, always: a broken tripwire must not wedge every shell call in the fleet.
    exit 0
}
