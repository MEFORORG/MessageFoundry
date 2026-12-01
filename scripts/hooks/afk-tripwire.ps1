# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    PreToolUse tripwire: stop three Class C acts in a shell command, and record the rest without
    stopping them (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4).

.DESCRIPTION
    THIS HOOK NOW BLOCKS SOME CLAUDE CODE SHELL CALLS. It denies the call, so the command does not
    run, for the three acts under WHAT IT STOPS below (BACKLOG #4408). Every act under WHAT IT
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
        `--dry-run`, `--porcelain`, `--short` and `--long` record nothing and are not judged.
        The plan also puts "the tightening and follow-on edits that Class B names" outside Class C;
        a path cannot say whether an edit tightens, so those commits are stopped too.
      * THE SAME PERMISSION DENIAL TWICE: a Bash or PowerShell call whose exact command text was
        denied twice in a row since the last owner turn, by anything that records a `reject` in the
        session's transcript except a hook (a permission rule, the auto mode classifier, the user).
        A run of the same call that went ahead starts the count again. A hook is left out because
        the guards here deny on state that changes, such as a time budget or another session's
        files. Trailing white space and the owner marker are ignored when the text is matched; any
        other change makes it another call. An owner turn is a user entry the transcript marks
        human, or one with no origin whose text does not open with a tag; at least an app notice
        with no origin passes that test too. The two denials
        have already happened by then and could not be stopped, because nothing here sees a denial
        before it happens; what is stopped is every later attempt at the same call. The first retry
        still runs, so a transient refusal can be retried once.
      * `main` RED FOR MORE THAN TWO HOURS: `gh pr merge` (not `--disable-auto`) and
        `gh api -X PUT .../pulls/<n>/merge`, onto the repository whose main is red. The state is
        read from the PR-state cache, <git-common-dir>/mefor-coord/pr-state.json
        (scripts/coord/pr_state.py), never from GitHub: `data.mainRedSince`, an ISO-8601 instant
        when main's head first read red in the current run of red reads, null otherwise, in a cache
        whose `data.fetchedAt` is under 30 minutes old. NOTHING WRITES `data.mainRedSince` YET, so
        this tripwire is inert until pr_state.py does; that writer is not built.
    The fourth section 4.4 tripwire, TWO SEATS ON ONE ITEM, is not built here. A second seat's
    `claim.ps1 -Take` is already refused by claim.ps1, and a code commit citing another worktree's
    item by scripts/hooks/claim_check.py; the takeover, `claim.ps1 -Release -Force`, is a #3998 act;
    and work on an item nobody claimed leaves nothing local for a hook to read.

    WHEN THE OWNER HAS APPROVED THE ACT. A stopped act runs once its command carries the shell
    comment `# MEFOR-CLASS-C-OWNER-OK`. Only an unquoted comment counts, in the reading of the shell
    that runs the text, so a message or heredoc that names the marker does not. THE MARKER IS
    SELF-SERVE: this hook does not check that an owner turn approved the act, so the marker rests on
    plan R5, that owner authority arrives only as a user turn in the session's own chat. The
    transcript this hook already reads does mark owner turns, so such a check could be built; it is
    not, and a session that ignores the deny reason can run the act. A run under it is
    recorded, with outcome `owner-marker`, and its note opens with RAN UNDER THE OWNER MARKER, so the
    digest, which prints the note and not the outcome, tells it from a stopped act.

    UNREADABLE INPUT FAILS OPEN, as the rest of this hook does: a payload, transcript, cache, git
    call or directory this hook cannot read stops nothing, and a stopping tripwire that fails says
    so on stderr. Each git call is bounded at 5 seconds, all of one tool call's git calls share a
    6-second budget, past which none is made, and the record runs in a child process bounded at
    8 seconds.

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
    reads <x> as the program.

    It reads the text twice: with no escapes, as it always did, and with the escapes of the shell
    that runs it (bash's backslash for the Bash tool and `bash -c`, PowerShell's backtick and doubled
    quote for the PowerShell tool and `pwsh -Command`; both when the tool is unknown). It records an
    act either reading sees. A reading that ignored `\"` closed the span there, so the span's real
    closing quote opened another, and a later act read as quoted text.

    WHAT IT DOES NOT SEE (SAIDS section 9: a rule is not a control until something enforces it).
    A script file that runs one of these acts, an alias or variable that spells the command, git
    plumbing that deletes or moves a ref (`update-ref -d`, `branch -D`), and every non-shell tool.
    Nor config that does an act without a flag, at least: a `-c` key that runs a command
    (`core.pager`, `core.editor`, `sequence.editor`, `core.sshCommand`, `core.fsmonitor`,
    `diff.external`, `credential.helper`, `gpg.program`) or moves the work tree (`core.worktree`);
    config set through the environment (`GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>` and
    `GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`, or a
    moved `HOME` or `XDG_CONFIG_HOME`); and a persistent `git config core.hooksPath <dir>` write.
    The stopping tripwires do not see, at least: a commit made any way but `git commit` (an alias,
    `commit-tree`, a merge, cherry-pick, revert, rebase or `am` that commits itself, a script); a
    commit whose directory, repository, index or paths the text does not tell (a variable,
    `--git-dir`, `GIT_DIR`, `GIT_INDEX_FILE`); a `cd` in a subshell, which is still followed after the
    subshell ends; a `cd X && git commit` whose X does not exist, judged though it never commits;
    a denial of any tool but Bash and PowerShell, a denial by a hook, or one retried
    with different text; a subagent's own denials, if the payload names neither its transcript nor
    its agent id (not measured); a merge through GraphQL, `GH_REPO`, a `{owner}/{repo}` placeholder,
    or a remote other than `origin`; and every non-shell tool. Covering another tool needs a wider
    matcher in .claude/settings.json, which is the owner's.

    A KNOWN DUPLICATE. This is one more hand-written reading of shell text beside the ones in
    block-blanket-git-stage.ps1 and block-unbounded-fs-scan.ps1, whose header says the copies should
    become one shared helper; each copy has its own blind spots until then.

    FAST, AND OFFLINE AS FAR AS decision.ps1 CAN TELL: no network call. Its own git calls are local
    and run only for a `git commit` or a merge act, inside the budget above. Every call reads the last
    4 MiB of the session's transcript, and parses lines of it only when that tail holds a `reject`.
    On a hit, decision.ps1 -NoPost runs a few local `git rev-parse` calls, never probes a shared
    root, and skips a seat registry on a share it can detect: at least a UNC path, a drive letter
    Windows reports as a network drive, and a path whose kind cannot be told. It does NOT detect a
    share mounted under `/`, or a junction or symlink to a share; a registry there is read, and a
    dead server can then hang the hook. A command naming none of the words a hit needs is not
    tokenised at all. It runs under
    scripts/hooks/shell-guard-dispatch.ps1, after block-blanket-git-stage.ps1, whose length cap
    bounds what reaches it, and the dispatcher passes its context-only answer through. Fail-open on
    any error.

    WIRING IS NOT ASSERTED HERE ON PURPOSE. Which guards run is a property of settings.json.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:OwnerMarker = 'MEFOR-CLASS-C-OWNER-OK'
$script:TranscriptTailBytes = 4MB
# Every git call this hook makes on one tool call shares this budget, and the record gets its own;
# together they stay inside this hook's 15-second share of the dispatcher's timeout, because a hook
# that times out lets the command run. A call past its budget is not made, which fails open.
$script:GitBudgetEnds = [DateTime]::UtcNow.AddSeconds(6)
$script:RecordSeconds = 8
# The root CLAUDE.md sections plan section 3's Class C row names; Test-ClassCPath holds its paths.
$script:ClassCClaudeMdSections = @('0', '5', '9', '11')

function Split-TripwireSegments([string]$Text, [string]$Dialect = 'literal', $Comments = $null) {
    <#
      Segments of tokens; a token is @{ T = text; Q = any part of it was quoted or escaped }.

      $Dialect is how an escape reads. 'literal' honours none, so a quoted span closes at the next
      same quote. 'bash' honours a backslash: outside quotes, before `"`, `\`, `$` or a backtick
      inside double quotes, and anywhere inside $'...'. 'pwsh' honours a backtick, outside quotes and
      inside double quotes, and a doubled quote inside either kind. Find-Tripwires reads the text
      literally and in its shell's dialect, and keeps every hit: a reading that took an escaped quote
      for a close read the command after it as quoted text.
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
    $i = 0
    $n = $Text.Length
    while ($i -lt $n) {
        $ch = $Text[$i]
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
        if ($ch -eq '#' -and -not $inTok) {
            $eol = $Text.IndexOf("`n", $i)
            $end = if ($eol -lt 0) { $n } else { $eol }
            # Collected for the owner-approval marker, which counts only as a comment.
            if ($null -ne $Comments) { $Comments.Add($Text.Substring($i, $end - $i)) }
            $i = $end
            continue
        }
        if ($ch -eq ' ' -or $ch -eq "`t" -or $ch -eq "`r" -or $ch -eq ')' -or $ch -eq '}') { . $endToken; $i++; continue }
        if (($ch -eq '(' -or $ch -eq '{') -and $i -gt 0 -and $Text[$i - 1] -eq '$') { . $endToken; $i++; continue }
        if ($separators.Contains($ch)) { . $endSegment; $i++; continue }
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

function Find-Tripwires([string]$Command, [int]$Depth, $Hits, [string]$Shell = '', [string]$Cwd = '', $Found = $null) {
    # $Found, when given, collects for the stopping tripwires (BACKLOG #4408): Commits, each
    # `git commit` with the directory it runs in, and Merges, each merge act.
    if ($Depth -gt 2 -or -not $Command) { return }
    $text = Remove-TripwireBodies $Command
    $skip = @('sudo', 'command', 'exec', 'time', 'nohup', 'env', 'do', 'then', 'else', 'if', 'while', 'until', '!', '.', 'elif')
    # An act any reading sees is recorded (Get-TripwireDialects says which readings run). A STOP is
    # taken only from the reading of the shell that runs the text: a reading that mis-closes an
    # escaped quote can invent a `git commit` the shell never runs, and a record may over-count
    # where a deny may not.
    $dialects = @(Get-TripwireDialects $text $Shell)
    $stopDialect = Get-StopDialect $text $Shell
    $scannedBodies = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($dialect in $dialects) {
        # A `cd` moves the directory the commands after it run in, within one reading.
        $dir = $Cwd
        $pushed = [System.Collections.Generic.Stack[string]]::new()
        $collect = if ($dialect -eq $stopDialect) { $Found } else { $null }
        foreach ($seg in (Split-TripwireSegments $text $dialect)) {
            if (@($seg | Where-Object { -not $_.Q -and $_.T -match '^-AllowOrphanedAllocations(:\$?true)?$' }).Count) {
                $Hits.Add('-AllowOrphanedAllocations')
            }
            # A moved repository or index (`$env:GIT_DIR = ...`, `export GIT_INDEX_FILE=...`) is one
            # this hook cannot read, so no commit after it in this reading is judged.
            if ($seg[0].T -match '^\$env:GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)$' -or
                ($seg[0].T -eq 'export' -and @($seg | Where-Object { $_.T -match '^GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)=' }).Count)) {
                $dir = ''
                continue
            }
            $k = 0
            # Skip an environment assignment (X=1), a PowerShell assignment ($r = ... , $null = ...)
            # and the keywords that can stand in front of a command.
            while ($k -lt $seg.Count -and -not $seg[$k].Q -and (
                    $seg[$k].T -match '^[A-Za-z_][A-Za-z0-9_]*=' -or $seg[$k].T -match '^\$[\w:]+$' -or
                    $seg[$k].T -in @('=', '+=') -or $skip -contains $seg[$k].T)) { $k++ }
            if ($k -ge $seg.Count) { continue }
            # The same, as an assignment in front of the command it governs.
            $segDir = if (@($seg[0..$k] | Where-Object { -not $_.Q -and $_.T -match '^GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)=' }).Count) { '' } else { $dir }
            # pre-commit's own skip list, set in front of the command it governs.
            if (@($seg[0..$k] | Where-Object { -not $_.Q -and $_.T -match '^SKIP=.' }).Count) { $Hits.Add('SKIP= (pre-commit hook skip)') }
            $prog = Get-ProgramLeaf $seg[$k].T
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
                        # Two readings often give one body; read it once.
                        if ($scannedBodies.Add("$inner|$segDir|$body")) { Find-Tripwires $body ($Depth + 1) $Hits $inner $segDir $collect }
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
                $commit = if ($collect) { Get-GitCommitCall $argv $segDir }
                if ($commit) { $collect.Commits.Add($commit) }
            } elseif ($prog -eq 'gh') {
                if (Test-KillSwitchWrite $argv) { $Hits.Add('a write to the MEFOR_AFK_KILL kill switch') }
                $merge = if ($collect) { Get-MergeAct $argv }
                if ($merge) { $collect.Merges.Add([pscustomobject]@{ Dir = $segDir; Repo = $merge.Repo; What = $merge.What }) }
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
    if ($script:GitBudgetEnds -lt $deadline) { $deadline = $script:GitBudgetEnds }
    return Invoke-TripwireProcess 'git' (@('--no-optional-locks', '-c', 'core.fsmonitor=false', '-C', $Dir) + $GitArgs) $deadline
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
    $p = $Path
    if ($p -eq '~' -or $p -match '^~[\\/]') { $p = $HOME + $p.Substring(1) }
    elseif (-not [System.IO.Directory]::Exists($p) -and $p -match '^/([A-Za-z])(/.*)?$') {
        # Git Bash spells D:\x as /d/x.
        $p = $Matches[1] + ':/' + ([string]$Matches[2]).TrimStart('/')
    }
    if (-not [System.IO.Path]::IsPathRooted($p)) {
        if (-not $Base) { return $null }
        $p = [System.IO.Path]::Combine($Base, $p)
    }
    if (-not [System.IO.Directory]::Exists($p)) {
        # A POSIX path .NET cannot resolve (Git Bash's /tmp) may exist for the shell, so it is unknown.
        if ($p.StartsWith('/') -and [System.IO.Path]::DirectorySeparatorChar -eq '\') { return $null }
        return $script:CdMissing
    }
    return [System.IO.Path]::GetFullPath($p)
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

function Get-GitCommitCall($Argv, [string]$Dir) {
    # A `git ... commit`: the directory it runs in and its arguments after `commit`, read with the
    # corrected global-option list. `-C` moves the directory as git does; --git-dir and --work-tree
    # make it unknowable here, so the directory is then $null and nothing is judged.
    $valued = $script:GitValuedOptionLists[1]
    $k = 0
    while ($k -lt $Argv.Count -and $Argv[$k].T.StartsWith('-')) {
        $t = $Argv[$k].T
        if ($t -ceq '-C') {
            $Dir = if ($k + 1 -lt $Argv.Count) { Resolve-TripwireDir $Dir $Argv[$k + 1].T } else { '' }
            # git fails there, so nothing is committed.
            if ($Dir -eq $script:CdMissing) { $Dir = '' }
        }
        elseif ($t -cmatch '^--(git-dir|work-tree)(=|$)') { $Dir = $null }
        if ($t -cin $valued) { $k++ }
        $k++
    }
    if ($k -ge $Argv.Count -or $Argv[$k].T -cne 'commit') { return $null }
    return [pscustomobject]@{
        Dir  = $Dir
        Args = @(if ($k + 1 -lt $Argv.Count) { $Argv[($k + 1)..($Argv.Count - 1)] })
    }
}

function Get-CommitMode($CommitArgs) {
    # What `git commit` would record, from its own options: the index (no option), every tracked
    # change (-a), the named paths (pathspecs, --only being the default), or both (-i). A redirection
    # (`<<EOF`, `2>&1`, `> f`) is not a pathspec.
    $mode = [pscustomobject]@{ Dry = $false; All = $false; Include = $false; Unknown = $false; Paths = [System.Collections.Generic.List[string]]::new() }
    $longValued = @('--message', '--file', '--reuse-message', '--reedit-message', '--author', '--date', '--template',
        '--fixup', '--squash', '--cleanup', '--trailer', '--pathspec-from-file')
    $ended = $false
    for ($p = 0; $p -lt $CommitArgs.Count; $p++) {
        $t = $CommitArgs[$p].T
        if (-not $ended -and $t -match '^(\d*|&|\*)(<<<|<<-?|<|>>|>\||>)(.*)$') {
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
            $name = $t.Split('=')[0]
            if ($name -ceq '--all') { $mode.All = $true }
            elseif (Test-LongOption $t '--include' 5) { $mode.Include = $true }
            # --porcelain, --short and --long imply --dry-run.
            elseif ((Test-LongOption $t '--dry-run' 4) -or (Test-LongOption $t '--porcelain' 4) -or
                (Test-LongOption $t '--short' 4) -or (Test-LongOption $t '--long' 4)) { $mode.Dry = $true }
            # A path list in a file is unread here, so every tracked change is judged instead.
            if (Test-LongOption $t '--pathspec-from-file' 12) { $mode.All = $true }
            if (-not $t.Contains('=') -and $name.Length -ge 4 -and
                @($longValued | Where-Object { $_.StartsWith($name, [StringComparison]::Ordinal) }).Count) { $p++ }
            continue
        }
        $chars = $t.Substring(1).ToCharArray()
        for ($c = 0; $c -lt $chars.Count; $c++) {
            $ch = [string]$chars[$c]
            if ($ch -ceq 'a') { $mode.All = $true }
            elseif ($ch -ceq 'i') { $mode.Include = $true }
            # A value letter takes the rest of the cluster, or the next word when it ends the cluster.
            elseif ('mFCct'.Contains($ch)) { if ($c -eq $chars.Count - 1) { $p++ }; break }
            elseif ('uS'.Contains($ch)) { break }
        }
    }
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

function Test-ClassCPath([string]$Path, [string]$Slug) {
    # Plan section 3's Class C row, as far as a path says it. Case-sensitive, as git paths are.
    if ($Path -cmatch '^(scripts/hooks/|\.github/workflows/)' -or
        $Path -cmatch '^(\.claude/settings[^/]*\.json|\.pre-commit-config\.yaml)$' -or
        $Path -cmatch '(^|/)skills/(driver|empower|seat|manager|lander|builder|watchdog|special)/') { return $true }
    if ($Slug -eq 'mefororg/messagefoundry' -and
        $Path -cmatch '^docs/(Secure_AI_Development_Standards|Secure_Development_Standards)\.md$') { return $true }
    if ($Slug -eq 'mefororg/korus' -and $Path -cmatch '^roles/') { return $true }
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

function Get-ClassCItems([string]$Dir, $Mode, [string]$Base) {
    # The Class C paths, and CLAUDE.md sections, in what the commit would record against $Base; a
    # HashSet, or $null when git cannot say.
    # Against HEAD the index is `--cached` alone, which also works on an unborn branch.
    $cached = if ($Base -eq 'HEAD') { @('--cached') } else { @('--cached', $Base) }
    $specs = [System.Collections.Generic.List[object]]::new()
    if ($Mode.All) { $specs.Add([pscustomobject]@{ Rev = @($Base); Paths = @() }) }
    elseif ($Mode.Paths.Count) {
        if ($Mode.Include) { $specs.Add([pscustomobject]@{ Rev = $cached; Paths = @() }) }
        $specs.Add([pscustomobject]@{ Rev = @($Base); Paths = @($Mode.Paths) })
    } else { $specs.Add([pscustomobject]@{ Rev = $cached; Paths = @() }) }
    $items = [System.Collections.Generic.HashSet[string]]::new()
    $slug = $null
    foreach ($spec in $specs) {
        $rev = @($spec.Rev); $paths = @($spec.Paths)
        # --no-relative: the names are the repository's, whatever diff.relative says.
        $names = Invoke-TripwireGit $Dir (@('diff') + $rev + @('--name-only', '-z', '--no-renames', '--no-relative') + $(if ($paths.Count) { @('--') + $paths } else { @() }))
        if (-not $names -or $names.Code -ne 0) { return $null }
        foreach ($path in @(([string]$names.Out).Split([char]0) | Where-Object { $_ })) {
            if ($null -eq $slug -and $path -cmatch '^(CLAUDE\.md|docs/Secure_|roles/)') { $slug = Get-DirRepoSlug $Dir }
            if ($path -ceq 'CLAUDE.md' -and $slug -eq 'mefororg/messagefoundry') {
                $sections = Get-ClaudeMdSections $Dir $rev
                if ($null -eq $sections) { return $null }
                foreach ($s in $sections) { if ($s -in $script:ClassCClaudeMdSections) { $null = $items.Add("CLAUDE.md section $s") } }
            } elseif (Test-ClassCPath $path ([string]$slug)) {
                $null = $items.Add($path)
            }
        }
    }
    return , $items
}

function Get-ClassCBase([string]$Dir) {
    # What the commit's diff is taken against: HEAD, or, while a merge, cherry-pick or revert is in
    # progress, the tree git makes by itself (`merge-tree`). What git applied cleanly, from either
    # side, is then not this commit's diff; a conflict resolution, an edit slipped in, or a change
    # dropped from the other side is. $null when git cannot say.
    $gitDir = Invoke-TripwireGit $Dir @('rev-parse', '--absolute-git-dir')
    if (-not $gitDir -or $gitDir.Code -ne 0) { return $null }
    $gd = ([string]$gitDir.Out).Trim()
    $args3 = $null
    foreach ($ref in @('MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD')) {
        $file = [System.IO.Path]::Combine($gd, $ref)
        if (-not [System.IO.File]::Exists($file)) { continue }
        $oid = ([System.IO.File]::ReadAllText($file).Split("`n")[0]).Trim()
        if ($oid -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') { return $null }
        $args3 = switch ($ref) {
            'MERGE_HEAD' { @('merge-tree', '--write-tree', 'HEAD', $oid) }
            'CHERRY_PICK_HEAD' { @('merge-tree', '--write-tree', '--merge-base', "$oid^", 'HEAD', $oid) }
            'REVERT_HEAD' { @('merge-tree', '--write-tree', '--merge-base', $oid, 'HEAD', "$oid^") }
        }
        break
    }
    if (-not $args3) { return 'HEAD' }
    # Exit 1 is a merge with conflicts, whose tree still comes first.
    $tree = Invoke-TripwireGit $Dir $args3
    if (-not $tree -or $tree.Code -gt 1) { return $null }
    $treeOid = ([string]$tree.Out).Split("`n")[0].Trim()
    if ($treeOid -notmatch '^[0-9a-f]{40}([0-9a-f]{24})?$') { return $null }
    return $treeOid
}

function Get-ClassCChanges([string]$Dir, $CommitArgs) {
    # The Class C paths a `git commit` in $Dir would record, sorted, or $null when git cannot say.
    $mode = Get-CommitMode $CommitArgs
    if ($mode.Dry) { return @() }
    if ($mode.Unknown) { return $null }
    $base = Get-ClassCBase $Dir
    if (-not $base) { return $null }
    $items = Get-ClassCItems $Dir $mode $base
    if ($null -eq $items) { return $null }
    return , @($items | Sort-Object)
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
        return [pscustomobject]@{ What = 'gh pr merge'; Repo = $repo }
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
        if ($put -and $repo) { return [pscustomobject]@{ What = 'gh api pulls merge'; Repo = $repo } }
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
    if (-not [System.IO.File]::Exists($file)) { return $null }
    $doc = [System.IO.File]::ReadAllText($file) | ConvertFrom-Json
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

function Test-OwnerTurn([string]$Line) {
    # A transcript line that is a turn from the session's own chat: a user entry that is not a tool
    # result, a meta entry (a skill body, a hook's feedback, a peer's message), a compact summary or a
    # sidechain entry (a subagent's brief), and whose origin, where the entry names one, is human.
    # An entry with no origin counts unless its text opens with a tag, the shape of an injected event
    # (`<ci-monitor-event>`, `<task-notification>`, `<system-reminder>`). An owner's AskUserQuestion
    # answer is a tool result, so it is not a turn here; the marker is that route.
    $o = ConvertFrom-TranscriptLine $Line
    if ((Get-TripwireKey $o 'type') -ne 'user') { return $false }
    foreach ($flag in @('isMeta', 'isCompactSummary', 'isSidechain')) { if ((Get-TripwireKey $o $flag) -eq $true) { return $false } }
    $origin = Get-TripwireKey $o 'origin'
    if ($null -ne $origin -and (Get-TripwireKey $origin 'kind') -ne 'human') { return $false }
    $content = Get-TripwireKey (Get-TripwireKey $o 'message') 'content'
    $text = if ($content -is [string]) { $content } else {
        $blocks = @($content | Where-Object { $null -ne $_ })
        if (@($blocks | Where-Object { (Get-TripwireKey $_ 'type') -eq 'tool_result' }).Count) { return $false }
        @($blocks | Where-Object { (Get-TripwireKey $_ 'type') -eq 'text' } | ForEach-Object { [string](Get-TripwireKey $_ 'text') }) -join "`n"
    }
    if (-not $text) { return $false }
    return ($null -ne $origin -or $text.TrimStart() -notmatch '^<[A-Za-z][\w-]*[\s/>]')
}

function Get-TripwireTranscript($Payload) {
    # The transcript of the session making the call. A subagent's entries are in their own file,
    # <session dir>/subagents/agent-<id>.jsonl beside the session's; which of these a PreToolUse
    # payload carries for a subagent is NOT MEASURED here, so each is tried in turn.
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

function Get-RepeatedDenialCount($Payload, [string]$Tool, [string]$Command) {
    # How many times in a row this call was denied: its tool and its command text, both less the
    # owner marker and trailing white space, read from the last 4 MiB of the session's transcript.
    # A run of the call that went ahead, or an owner turn, starts the count again. 0 when that cannot
    # be read. A hook's denial neither counts nor resets: guards here refuse on state that changes
    # (a time budget, another session's files), and a retry once it changes is not the same denial.
    $path = Get-TripwireTranscript $Payload
    if (-not $path -or -not [System.IO.File]::Exists($path)) { return 0 }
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
    $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
    $want = Remove-OwnerMarker $Command
    # Most transcripts hold no denial, or not of this call, so most calls stop at one of these. The
    # second looks for the command as JSON spells it, without its closing quote, so a copy that ends
    # in the marker or white space still passes; the parse below decides.
    if ($text -notmatch '"decision"\s*:\s*"reject"') { return 0 }
    $spelled = ($want | ConvertTo-Json -Compress)
    if (-not $want -or -not $text.Contains($spelled.Substring(0, $spelled.Length - 1))) { return 0 }
    $lines = $text.Split("`n")
    # A tail that starts mid-line drops that line.
    $first = if ($start -gt 0) { 1 } else { 0 }
    $ids = [System.Collections.Generic.HashSet[string]]::new()
    $count = 0
    for ($i = $first; $i -lt $lines.Count; $i++) {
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
        } elseif ($count -and $l -match '[,{]"type"\s*:\s*"user"' -and -not $l.Contains('"tool_use_id"') -and (Test-OwnerTurn $l)) {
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

function Test-OwnerMarker([string]$Command, [string]$Shell) {
    # The owner-approval marker, as an unquoted shell comment in the reading a stop is taken from:
    # quoted text, or a heredoc, that names it does not count.
    if (-not $Command.Contains($script:OwnerMarker)) { return $false }
    $text = Remove-TripwireBodies $Command
    $comments = [System.Collections.Generic.List[string]]::new()
    $null = Split-TripwireSegments $text (Get-StopDialect $text $Shell) $comments
    return [bool]@($comments | Where-Object { $_ -cmatch "^#[ \t]*$($script:OwnerMarker)(?![\w-])" }).Count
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
    # The stopping tripwires: what each saw, for the session (Stops) and for the record (Notes). A
    # record names the acts and paths, never the command text, which can carry a secret.
    $stops = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $toolProp = $j.PSObject.Properties['tool_name']
    $toolName = if ($toolProp) { [string]$toolProp.Value } else { '' }
    $shell = if ($toolName -eq 'Bash') { 'bash' } elseif ($toolName -eq 'PowerShell') { 'pwsh' } else { '' }

    # The same denial twice, on every call: any command can be denied.
    try {
        # A retry the owner approved carries the marker, so it is matched without it.
        $denied = Get-RepeatedDenialCount $j $toolName $command
        if ($denied -ge 2) {
            $stops.Add("this exact $toolName command was denied $denied times in a row since the last turn in your own chat. " +
                'The same permission denial twice is a Class C tripwire, so no further attempt at it runs; a ' +
                'different command that routes around the denial is the same act')
            $notes.Add("the same $toolName denial twice ($denied since the last owner turn)")
        }
    } catch {
        # Unreadable transcript: fail open, as the rest of this hook does, and say so.
        [Console]::Error.WriteLine("afk-tripwire: the same-denial tripwire could not read the transcript, so it stopped nothing: $($_.Exception.Message)")
    }

    # Every other hit needs one of these words, so most shell calls stop here without being tokenised.
    if ($command -match '\bgit\b|\bgh\b|remove\.ps1|claim\.ps1|AllowOrphanedAllocations|MEFOR_AFK_KILL|SKIP=') {
        $cwdProp = $j.PSObject.Properties['cwd']
        $cwd = if ($cwdProp -and [System.IO.Directory]::Exists([string]$cwdProp.Value)) { [string]$cwdProp.Value } else { (Get-Location).ProviderPath }
        $found = [pscustomobject]@{
            Commits = [System.Collections.Generic.List[object]]::new()
            Merges  = [System.Collections.Generic.List[object]]::new()
        }
        Find-Tripwires $command 0 $hits $shell $cwd $found

        # A diff touching Class C paths, judged once per commit the readings found.
        $judged = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($c in $found.Commits) {
            if (-not $c.Dir -or -not $judged.Add("$($c.Dir)|$(@($c.Args | ForEach-Object { $_.T }) -join [char]1)")) { continue }
            try { $paths = Get-ClassCChanges $c.Dir $c.Args } catch {
                $paths = $null
                [Console]::Error.WriteLine("afk-tripwire: the Class C path tripwire could not judge a commit, so it stopped nothing: $($_.Exception.Message)")
            }
            if ($paths -and @($paths).Count) {
                $list = @($paths) -join ', '
                $stops.Add("this commit's diff touches Class C paths: $list. A diff touching a Class C path is a Class C tripwire, so the commit did not run")
                $notes.Add("git commit touching Class C paths: $list")
            }
        }

        # main red for more than two hours, judged against each merge act's repository.
        if ($found.Merges.Count) {
            try { $red = Get-MainRed ([DateTime]::UtcNow) } catch {
                $red = $null
                [Console]::Error.WriteLine("afk-tripwire: the red-main tripwire could not read its cache, so it stopped nothing: $($_.Exception.Message)")
            }
            if ($red) {
                foreach ($m in $found.Merges) {
                    $target = if ($m.Repo) { Get-RepoSlug $m.Repo } elseif ($m.Dir) { Get-DirRepoSlug $m.Dir } else { '' }
                    if ($target -and $target -eq $red.Repo) {
                        $at = $red.Since.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
                        $stops.Add("this is a merge ($($m.What)) onto $target, whose main has read red since $at, more than two hours. " +
                            '`main` red for more than two hours is a Class C tripwire, so the merge did not run')
                        $notes.Add("$($m.What) onto $target with main red since $at")
                        break
                    }
                }
            }
        }
    }
    if (-not $hits.Count -and -not $stops.Count) { exit 0 }
    $what = (@($hits | Select-Object -Unique) -join ', ')
    $marked = $stops.Count -and (Test-OwnerMarker $command $shell)

    $sidProp = $j.PSObject.Properties['session_id']
    $sid = if ($sidProp) { [string]$sidProp.Value } else { '' }
    if ($env:CLAUDE_CODE_REMOTE -eq 'true') {
        $logged = 'Not recorded here: a cloud session keeps no decision log, so your Manager logs it.'
    } else {
        try {
            $decision = Join-Path (Split-Path -Parent $PSScriptRoot) 'coord/decision.ps1'
            $tool = if ($toolProp) { $toolName } else { 'shell' }
            $parts = @(@($notes) + @(if ($what) { "carried: $what" }))
            $outcome = if (-not $stops.Count) { 'detected' } elseif ($marked) { 'owner-marker' } else { 'stopped' }
            # The outcome leads the note, because the digest prints the note and not the outcome.
            $lead = switch ($outcome) { 'stopped' { 'STOPPED' } 'owner-marker' { 'RAN UNDER THE OWNER MARKER' } default { 'detected' } }
            # A child process with a deadline: the header says a seat registry on a share can hang
            # decision.ps1, and a hook that times out lets a stopped command run.
            $run = Invoke-TripwireProcess ([Environment]::ProcessPath) @('-NoProfile', '-NonInteractive', '-File', $decision,
                '-Log', '-Kind', 'tripwire', '-Class', 'C', '-Session', $sid, '-NoPost', '-Outcome', $outcome,
                '-Note', "$lead, $tool command: $($parts -join '; ')") ([DateTime]::UtcNow.AddSeconds($script:RecordSeconds))
            $out = if ($run) { @(([string]$run.Out) -split "\r?\n") } else { @() }
            $id = @($out | Where-Object { $_ -match '^LOGGED (\S+)' } | ForEach-Object { $Matches[1] })
            $logged = if ($id) { "Recorded as tripwire $($id[0]) in the decision log." }
            elseif (-not $run) { "Not recorded: decision.ps1 did not finish within $($script:RecordSeconds) seconds." }
            else { 'Not recorded: decision.ps1 wrote no record.' }
        } catch {
            $logged = "Not recorded: $($_.Exception.Message)"
        }
    }

    if ($stops.Count -and -not $marked) {
        $also = if ($what) { " It also carries $what, which is Class C as well." } else { '' }
        $reason = "AFK TRIPWIRE (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4) STOPPED THIS CALL: $($stops -join '; and ')." +
            "$also Do not route around it. Take it to the owner in the Class C bundle: a Builder stops and puts it in " +
            'its report; a Manager asks in its bundled AskUserQuestion; the Lander and the Watchdog put it in their ' +
            'table. Only once the owner has approved exactly this act as a turn in your own chat (plan R5), run the ' +
            "same command with the trailing shell comment # $($script:OwnerMarker), and that run is recorded too. $logged"
        Write-TripwireAnswer @{ permissionDecision = 'deny'; permissionDecisionReason = $reason }
        exit 0
    }
    if ($marked) {
        $context = "AFK TRIPWIRE (ADR 0211; docs/AUTONOMY-PLAN.md section 4.4): this call ran under the owner-approval " +
            "marker # $($script:OwnerMarker) although $($stops -join '; and '). Use it only for an act the owner approved " +
            "as a turn in your own chat (plan R5). $logged"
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
