# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    PreToolUse hook: put the account's current pool headroom in front of a session at the instant it
    spawns a worker.

.DESCRIPTION
    THE WATCHER COULD ALREADY COMPUTE THIS AND HAD NO WAY TO SAY IT (BACKLOG #1406). The usage
    collector is a statusLine; it writes `latest.json` and appends `history.jsonl`, and four things
    read those files. None of them can interrupt a running session. So a finding sat in a file and
    reached nobody until somebody happened to look.

    THAT SPLITS THE WATCHER'S JOB IN TWO, AND ONLY ONE HALF NEEDS DELIVERY.

      Naming the account with headroom WORKS ALREADY. A session needs that fact at exactly one
      moment -- just before it spawns -- and it CONTROLS that moment. Pulling the file at the point
      of use is the right design, not a compromise.

      Warning that a pool is nearly spent DOES NOT. A warning has to arrive at a moment nobody
      controls, and nothing here can interrupt a turn in progress.

    This hook closes the first half properly rather than inventing a channel for the second. It fires
    on the spawn tools, reads what the collector already wrote, and hands the session the number at
    the one moment the number changes a decision.

    WHY NOT A POLLER, MEASURED. A session that waits and checks is the most expensive state in the
    system: 2,108 metered tokens per waiting minute on a three-minute heartbeat and 22,275 on a
    ten-minute sleep loop, against ZERO once a turn ends. Buying delivery with a poll costs more than
    the warning saves. This hook makes no model call, sleeps for nothing, and runs only when a spawn
    is about to happen.

    WHY IT READS THROUGH usage.ps1 RATHER THAN latest.json DIRECTLY. Two reasons, and the second is
    the load-bearing one.

      One definition. `usage.ps1` already owns the honesty rules -- age per window, the staleness
      refusal, the future-dated-reading refusal, and the cross-root provenance check. A second
      implementation here would drift from it, and the drift would show up as two tools disagreeing
      about the same pool.

      The provenance check is not optional. A box runs several config roots, each a different
      account with its own pools. A reading published under another root, or carried forward from
      one, must never be reported as this session's headroom. Re-deriving that rule badly is how a
      spawn decision gets made against somebody else's quota.

    `usage.ps1` makes no network call of its own -- it reads the same files -- so this adds a reader
    of the FILES and NOT a second reader of the usage endpoint. That distinction matters: the
    endpoint returns 429 PER ENDPOINT rather than per caller, proven inside one process, so the
    design wants exactly one caller and this is not it.

    AN ABSENT OR UNREADABLE SOURCE IS UNKNOWN, AND SO IS A STALE ONE UNLESS usage.ps1 GRADES IT
    (its rule 2) -- NEVER ZERO, AND NEVER SILENCE. A confident
    number derived from a failed read is worse than no number: it converts "I should check" into "I
    already know". Every failure path below says what failed and prints UNKNOWN. The reader's own
    absence is included: an empty answer and a broken probe are byte-identical unless you test the
    source first, which is the same shape as `claude agents --json` returning an empty list and
    exit 0 against a config root that does not exist.

    EVERY NUMBER CARRIES ITS AGE, counted from the last time it was confirmed: it changed, or a session
    that had just called the API reported it. A percentage printed with no age beside it invites a
    decision on data that has already expired.

    IT NEVER BLOCKS. There is no deny path here at all. A separate gate decides whether a launch may
    proceed; this one only makes sure the session can see what it is about to spend. Every error
    exits 0.

    WIRING. PreToolUse in the tracked `.claude/settings.json`, matcher
    `^(Task|Agent|Workflow)$|spawn_task` -- the dispatch tools and nothing else. The cost is one pwsh
    spawn plus one child, roughly 0.7 s, which is nothing beside a dispatch and a standing tax if it
    were ever wired on `*`: measured 19.0 tool calls per turn on this repo's transcripts. The
    tool-name test below is a second, narrower filter, so a matcher widened later cannot quietly turn
    this into that tax.

    THE MATCHER MUST CARRY A REGEX CHARACTER, AND THAT IS NOT A STYLE CHOICE. Claude Code reads a
    matcher of only letters, digits, `_`, `-`, spaces, `,` and `|` as a list of EXACT tool names, and
    anything else as an unanchored JavaScript regex. This row shipped as
    `Task|Agent|Workflow|spawn_task`, which is the first form: it selected three tools and never
    `mcp__ccd_session__spawn_task`, because MCP names reach a matcher fully qualified and a bare
    `spawn_task` is not one. Nothing reported it -- a matcher that selects nothing looks exactly like
    a hook that ran and had nothing to say. The `^...$` anchors keep the three bare names exact so an
    unanchored `Task` cannot also take `TaskOutput`, and the trailing alternative stays unanchored on
    purpose, because it has to match a qualified name it does not spell out.
    `tests/test_claude_settings_contract.py` reads that row and evaluates it the way the client does,
    against the guard below, so the two cannot part again.

    A DESKTOP SESSION GETS A SECOND, LABELLED SOURCE (BACKLOG #1459; seat decision under owner
    delegation 2026-10-08, not an owner ruling). A Desktop or SDK session never runs a statusLine, so
    on a Desktop-only config root the statusLine reading stays UNKNOWN for good. For such a session the
    hook also reads the Steward's out-of-repo `status.json` and prints it as its own block, at least when
    the reading is UNKNOWN, held as a level_floor, or stale under any verdict; `$unconfirmed` below is the
    test. Four rules keep it from passing as a statusLine reading:

      Its own label. Every line it prints says where it came from, and its verdict line never
      replaces the statusLine verdict above it.

      Its own age and TTL. Each entry records when the Steward read it (`ts`) and how long the
      Steward itself would serve it (`ttl`, 300 s when absent or zero). The fallback serves an entry
      only while watch.py's _is_fresh would: not future-dated, younger than its TTL, and with its
      stored projection not run out. Otherwise it is UNKNOWN, never projected from. The statusLine's $MaxAgeMinutes does not
      apply to it. A desktop-sourced entry's data is older than its read time by `sample_age`, so the
      printed data age adds it.

      The pool the Steward would name for this session, chosen the way watch.py main() chooses it.
      A claude-desktop session is named first by the desktop app's own record for this session id
      (claude-code-sessions/<accountUuid>/<orgUuid>/local_*.json), searched as watch.py's
      _session_records() searches: under %APPDATA%\Claude and under every ~/.claude-desktop-* root,
      each root once, the newest 400 records across all of them. Without a record, a session with a
      pinned CLAUDE_CONFIG_DIR is named by that root's login record, after watch.py's self-check. An
      SDK session is named by the login record, after the same self-check, which watch.py skips there.
      watch.py's last resort for a Desktop session still without an org is the app's CURRENT account,
      a global signal that moves when the owner switches login, so the fallback refuses there rather
      than guess. The key is `organizationUuid`, or `acct:<accountUuid>` without one (SDK only), and
      an entry that does not show every identity field this session has is refused.

      The key is read exactly. watch.py also caches a contradicted read under `<key>|contradicted`,
      for the session that read alone; nothing here walks `pools`, so that entry is never served.

      Still a second copy of watch.py's rules, in another language. Nothing ties the two, so a change
      to at least watch.py's _is_fresh, TTL_OK, _desktop_pool, _session_records, SCAN_LIMIT,
      _cli_pool_selfcheck or CACHE_VERSION must be carried here by hand.

      No grade. The Steward's `state` field is a severity label, not a stop order (korus
      roles/COMMON.md, The three usage states), and usage.ps1's thresholds were set for statusLine
      readings. The fallback prints the numbers with their age and leaves grading to the reader.

    The file lives outside git and the Steward owns it. A schema version this hook does not know is
    UNKNOWN rather than a guess.

    A REPEAT GETS ONE SHORT LINE, NOT THE BLOCK. Measured 2026-10-22 over 26 transcripts: 182 firings,
    each about 680 bytes, nearly all repeating verdict text the session had already read. The full block
    prints when this session has not seen it for this config root, or when what it says has changed.
    Otherwise one line names the verdict and says it is unchanged. Silence is not the repeat answer:
    the rule above, NEVER SILENCE, exists because an empty injection looks the same as a hook that
    never ran.

      WHAT COUNTS AS A CHANGE is the block's own text, with reset times masked and ages kept only as a
      coarse bucket, since both move every call. Each percentage is kept as its 10-point band, so a
      move from 42% to 55% prints in full under any verdict, the fallback's ungraded numbers included.
      A new reason, wiring note, pool or provenance line changes the text, so it prints in full too.

      A HIGH READING ALWAYS PRINTS IN FULL. That means a WARN, CRITICAL or UNAVAILABLE verdict, a window
      line marked WARN or CRITICAL, or any percentage at 85 or more, which is usage.ps1's WARN
      threshold. The last two cover a high number under an UNKNOWN verdict. At least three routes reach
      one: the Steward fallback is ungraded, the reader downgrades a WARN to UNKNOWN on a root it does
      not trust, and a stale floor below the ceiling reads UNKNOWN on a root it does, while the gate may
      be halting on that number.

      THE STATE IS ADVICE THAT EXPIRES. The key is the session id, the agent id and the config root,
      because a Manager and its subagents share a session id. That the harness sends `agent_id` inside
      a subagent and not on the main thread is ASSUMED here, not measured. It lives in one small file
      per key in <git common dir>/mefor-coord/usage-headroom, found through _hookinput.ps1 without
      spawning git. The file cannot see a compaction, or a block the harness dropped, so the block
      prints in full again once the file is 30 minutes old; inside that window those two cases get
      the short line. At least these print the full block: a payload with no session id, a checkout
      with no common dir, a missing helper, and a missing, unreadable or unwritable state file. Under
      -StateDir it is off unless -DedupDir is also named, for the reason the fallback stays off there:
      a probe must not touch a real session's state.

.EXAMPLE
    Drive it by hand the way the harness drives it:
        '{"tool_name":"Task"}' | pwsh -NoProfile -File scripts\hooks\usage-headroom-inject.ps1
#>
[CmdletBinding()]
param(
    # The reader to consult. Parameterised so tests drive the REAL hook against a real reader and a
    # fixture, rather than re-implementing the rule -- and so the missing-reader path is reachable
    # without deleting anything.
    [string]$UsageScript = (Join-Path $PSScriptRoot "..\coord\usage.ps1"),
    # Handed straight to the reader. Left unset in production so the reader resolves THIS session's
    # config root; set by tests to a fixture directory.
    [string]$StateDir,
    # The stated staleness threshold. Passed through, so the prose below and the reader that decides
    # UNKNOWN cannot name two different numbers.
    [int]$MaxAgeMinutes = 20,
    # The Steward's cache, read as a labelled fallback (BACKLOG #1459). Unset in production, so the
    # path resolves the way the Steward's own watch.py resolves it; set by tests to a fixture.
    [string]$StewardStatusFile,
    # The login record that names this config root's pool. Unset in production; set by tests.
    [string]$LoginRecord,
    # The desktop app's session records. Unset in production (%APPDATA%\Claude\claude-code-sessions);
    # set by tests.
    [string]$DesktopSessionsDir,
    # The directory whose .claude-desktop-*\claude-code-sessions roots are searched too. Unset in
    # production ($HOME, which follows USERPROFILE as watch.py's expanduser does); set by tests.
    [string]$DesktopHomeDir,
    # Where the last-printed state lives. Unset in production (<local coord root>\usage-headroom); set by
    # tests. Under -StateDir with this unset, every firing prints in full.
    [string]$DedupDir
)

# No `Stop`: this hook informs, and a throw here would be a tool call broken by a decoration.
$ErrorActionPreference = "SilentlyContinue"

# The tools that start a worker. Held here rather than trusted to the matcher because a matcher is
# configuration and this file is not: wired on `*` by a future edit, the hook would otherwise pay its
# spawn cost on every tool call in the session.
$SPAWN_TOOLS = @("Task", "Agent", "Workflow")

# Functions only, no side effect on load. The repeat check uses its no-git common-dir lookup and hash.
# Without it the repeat check is off and every firing prints in full, which is the safe side.
$HookInputPath = Join-Path $PSScriptRoot "_hookinput.ps1"
$HaveHookInput = Test-Path -LiteralPath $HookInputPath
if ($HaveHookInput) { . $HookInputPath }

# Fold a value that came out of a FILE before putting it in prose the model reads.
#
# The reason strings below interpolate `published_by.config_root_env`, which is JSON any process on
# the box can write. A value carrying newlines would render a second block inside this notice, and a
# model reading top-down reaches the forged one first -- the shape BACKLOG #1040 measured against the
# worktree gate. Line structure is the whole exposure inside a sentence, so line structure is what is
# neutralised; '$', ';' and '&' do nothing here and are left alone.
function Get-Folded([object]$Value, [int]$Max = 300) {
    if ($null -eq $Value) { return "" }
    $s = [string]$Value
    $s = $s -replace "`r`n", " " -replace "`r", " " -replace "`n", " "
    $s = $s -replace "\s+", " "
    $s = $s.Trim()
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) + " ..." }
    return $s
}

function Write-Context([string]$Text, [string]$Verdict) {
    $statePath = Get-DedupPath
    $print = $Text
    $hash = $null
    $last = $null
    if ($statePath) {
        $hash = Get-CcxShortHash (Get-ChangeKey $Text) 32
        $age = $null
        try {
            $last = [System.IO.File]::ReadAllText($statePath).Trim()
            $age = ([datetime]::UtcNow - [System.IO.File]::GetLastWriteTimeUtc($statePath)).TotalMinutes
        }
        catch { $last = $null }
        $fresh = $null -ne $age -and $age -ge 0 -and $age -lt $REPRINT_MINUTES
        if ($fresh -and $last -ceq $hash -and -not (Test-AlwaysFull $Text $Verdict)) {
            $print = "[usage headroom: verdict $(Get-Folded $Verdict 40), unchanged since this session last spawned; block not repeated.]"
            $hash = $null
        }
    }
    $payload = [pscustomobject]@{
        hookSpecificOutput = [pscustomobject]@{
            hookEventName     = "PreToolUse"
            additionalContext = $print
        }
    }
    # The save comes AFTER the write and only if the write did not throw, so a hook killed or failing
    # before its output left records nothing as printed. A pipe the harness closed may not throw, and
    # that case is the one the reprint interval below still has to cover.
    $wrote = $false
    try { [Console]::Out.Write(($payload | ConvertTo-Json -Compress -Depth 6)); $wrote = $true } catch { }
    if ($wrote -and $hash) { Save-DedupState $statePath $hash ($null -eq $last) }
    exit 0
}

# A full print at least this often, even when nothing changed. The state file cannot see a compaction
# or a delivery the harness dropped, so it is advice that expires rather than a fact that stands.
$REPRINT_MINUTES = 30

# What has to differ for the block to count as changed: its text, with the numbers that move on every
# call masked. A percentage keeps its 10-point band, written as a LETTER so no digit survives to vary.
# The decimal separator may be a comma, because Format-Window formats under the current culture.
function Get-ChangeKey([string]$Text) {
    $k = [regex]::Replace($Text, "(\d+)(?:[.,]\d+)?%", {
            param($m) "band-" + [char](65 + [math]::Min(25, [math]::Floor([double]$m.Groups[1].Value / 10))) + "%"
        })
    # An age keeps a coarse bucket (under 5, 15 or 60 min, or older), so a jump from a fresh reading to
    # a stale one is a change while the minute-by-minute drift is not.
    $k = [regex]::Replace($k, "(\d+)(?:[.,]\d+)?\s*min\b", {
            param($m)
            $n = [double]$m.Groups[1].Value
            "age-" + $(if ($n -lt 5) { "A" } elseif ($n -lt 15) { "B" } elseif ($n -lt 60) { "C" } else { "D" }) + " min"
        })
    return ($k -replace "\d+h\d+m", "#h#m")
}

# WARN, CRITICAL and UNAVAILABLE print in full every time, and so does any block that names a WARN or
# CRITICAL window or shows a percentage at 85 or more. The last two catch a high reading under an
# UNKNOWN verdict; the header names the routes to one. 85 is usage.ps1's own WARN threshold.
function Test-AlwaysFull([string]$Text, [string]$Verdict) {
    if ($Verdict -in @("WARN", "CRITICAL", "UNAVAILABLE")) { return $true }
    if ($Text -cmatch "\b(WARN|CRITICAL) --") { return $true }
    foreach ($m in [regex]::Matches($Text, "(\d+)(?:[.,]\d+)?%")) {
        if ([int]$m.Groups[1].Value -ge 85) { return $true }
    }
    return $false
}

function Save-DedupState([string]$Path, [string]$Hash, [bool]$First) {
    try {
        $dir = Split-Path -Parent $Path
        [void][System.IO.Directory]::CreateDirectory($dir)
        # A session's first write prunes this hook's own files that nobody touched for a week.
        if ($First) {
            Get-ChildItem -LiteralPath $dir -Filter "*$DEDUP_EXT" -File |
                Where-Object { $_.LastWriteTimeUtc -lt [datetime]::UtcNow.AddDays(-7) } |
                Remove-Item -Force
        }
        [System.IO.File]::WriteAllText($Path, $Hash)
    }
    catch {
        # Never keep the PREVIOUS hash once a newer block went out: a later text matching it would be
        # called unchanged. No file is a full print next time, which is the safe side.
        try { [System.IO.File]::Delete($Path) } catch { }
    }
}

$DEDUP_EXT = ".usage-headroom"

# The file holding what this context last printed, or $null when dedup is off or the context cannot be
# named; $null means print in full. The key is the session id, the agent id and the config root: a
# Manager and its subagents share one session id, and only the agent id tells their contexts apart.
function Get-DedupPath {
    if (-not $SessionId -or -not $HaveHookInput) { return $null }
    $dir = $DedupDir
    if (-not $dir) {
        if ($StateDir) { return $null }
        $common = Get-CcxGitCommonDir (Get-CcxWorktreeRoot $PSScriptRoot)
        if (-not $common) { return $null }
        $dir = Join-Path (Join-Path $common "mefor-coord") "usage-headroom"
    }
    $root = if ($env:CLAUDE_CONFIG_DIR) { ConvertTo-CcxNormPath $env:CLAUDE_CONFIG_DIR } else { "(default)" }
    $key = "$SessionId`n$AgentId`n$($root.ToLowerInvariant())"
    return (Join-Path $dir ((Get-CcxShortHash $key 16) + $DEDUP_EXT))
}

$HEAD = "[usage headroom, read at the spawn point from the file the statusLine collector already " +
        "publishes. No API call was made and nothing polled; this is the file, at the one moment it " +
        "changes a decision.]"

$AGE_NOTE = "Ages are part of the reading, counted from the last time the number changed or a session " +
            "that had just called the API reported it; an idle session's repeat does not count. Anything " +
            "past $MaxAgeMinutes min reads UNKNOWN, or 'at least' where it still holds as a floor, or CRITICAL where its history projects a run-out."

# WHY AN UNKNOWN WILL NOT CLEAR ON ITS OWN (BACKLOG #1459). A bare "UNKNOWN" hid two causes that
# waiting cannot fix, and a session told only "UNKNOWN" waits for a number that cannot arrive. ONE
# note, never both: their remedies conflict, and the wiring fault has to be fixed first.
#
#   A WIRING FAULT the reader named -- for one, PowerShell source that bash cannot parse, which the
#   reader used to call WIRED_HERE. Any state but WIRED_HERE is named here. That is deliberately
#   wider than the reader's $dxUntrusted, which decides whether a READING is trusted; this decides
#   whether a fault is worth naming beside an UNKNOWN or a floor, and every one of them is. Skipped under
#   -StateDir, mirroring the reader: the caller named a directory, and the root above it need not be
#   wired at all.
#
#   A CLIENT THAT NEVER RUNS A statusLine. The collector is a statusLine, and a statusLine runs only
#   in the terminal UI. Measured 2026-09-30 across six config roots: every latest.json write lined up
#   with a session whose transcript records entrypoint "cli", and none with the "claude-desktop"
#   sessions that carried nearly all the traffic -- one correctly wired root had Desktop sessions that
#   day and a reading four days old. install-usage-statusline.ps1 names the SDK as never running it
#   either. Only those clients are named; any other entrypoint, an unfamiliar one included, gets no
#   note rather than a guess.
#
# THE REMEDY IS LABELLED AN OWNER ACTION. It rewrites a config root's settings.json, outside git, and
# this text lands in the context of every session about to spawn, which must not read it as a task.
function Get-CauseNote($Doc) {
    $st = if ($Doc) { Get-Folded $Doc.statusline_state 60 } else { "" }
    if (-not $StateDir -and $st -and $st -ne "WIRED_HERE") {
        $out = @("  statusLine ($st): " + (Get-Folded $Doc.statusline_line))
        $rem = @(@($Doc.statusline_remedy) | ForEach-Object { Get-Folded $_ } | Where-Object { $_ })
        if ($rem.Count -gt 0) {
            $out += "  remedy, an OWNER action (it writes a config root outside git; do not run it yourself):"
            $out += @($rem | ForEach-Object { "    $_" })
        }
        return $out
    }
    if (Test-NoStatusLineClient) {
        return @("  publisher: this session's entrypoint is '$(Get-Entrypoint)', which never runs a statusLine, so " +
            "nothing this session does will refresh this file. Only an interactive terminal 'claude' " +
            "session pinned to this config root publishes it.")
    }
    return @()
}

function Get-Entrypoint { Get-Folded $env:CLAUDE_CODE_ENTRYPOINT 40 }

# watch.py's test, `entrypoint.startswith("claude-desktop")`: case-sensitive and a prefix.
function Test-DesktopEntrypoint { return ((Get-Entrypoint) -clike "claude-desktop*") }

# Only these clients are named; any other entrypoint, an unfamiliar one included, is not.
function Test-NoStatusLineClient {
    return ((Test-DesktopEntrypoint) -or (Get-Entrypoint) -like "sdk-*")
}

# Numbers in prose are formatted invariantly, so a comma-decimal locale cannot print "1,5".
function Format-Number([string]$Pattern, [double]$Value) {
    return $Value.ToString($Pattern, [System.Globalization.CultureInfo]::InvariantCulture)
}

# THE STEWARD'S status.json, AS A LABELLED FALLBACK (BACKLOG #1459; seat decision under owner
# delegation 2026-10-08, not an owner ruling). The header says why each refusal below exists. Returns
# the lines to print, or nothing when the fallback does not apply.
#
# UNDER -StateDir IT RUNS ONLY WHEN ALL FOUR INPUTS ARE NAMED. A caller that named a state directory
# is a test or a by-hand probe, and falling through to the real ~/.claude, ~/.claude-desktop-* or
# %APPDATA% files there would read a live account's numbers into a fixture run.
function Get-StewardFallback {
    if (-not (Test-NoStatusLineClient)) { return @() }
    if ($StateDir -and -not ($StewardStatusFile -and $LoginRecord -and $DesktopSessionsDir -and $DesktopHomeDir)) { return @() }

    # WHERE THE STEWARD WRITES, resolved the way watch.py resolves DIR: MEFOR_USAGE_DIR, else the config
    # root's mefor-usage; and when that directory holds no usage-now.py, the directory beside watch.py,
    # but only if THAT one holds it. The settings files invoke watch.py by absolute path under
    # ~/.claude/mefor-usage (korus roles/retired/STEWARD.md 3c), so that is "beside watch.py" here.
    $cfg = $env:CLAUDE_CONFIG_DIR
    $statusPath = $StewardStatusFile
    if (-not $statusPath) {
        $dir = $env:MEFOR_USAGE_DIR
        if (-not $dir) { $dir = Join-Path $(if ($cfg) { $cfg } else { Join-Path $HOME ".claude" }) "mefor-usage" }
        $beside = Join-Path (Join-Path $HOME ".claude") "mefor-usage"
        if (-not (Test-Path -LiteralPath (Join-Path $dir "usage-now.py")) -and
            (Test-Path -LiteralPath (Join-Path $beside "usage-now.py"))) {
            $dir = $beside
        }
        $statusPath = Join-Path $dir "status.json"
    }
    # watch.py's CLAUDE_JSON: the pinned root's .claude.json, or ~/.claude.json for the default root.
    $loginPath = $LoginRecord
    if (-not $loginPath) {
        $loginPath = if ($cfg) { Join-Path $cfg ".claude.json" } else { Join-Path $HOME ".claude.json" }
    }
    $sessionsDir = $DesktopSessionsDir
    if (-not $sessionsDir -and $env:APPDATA) { $sessionsDir = Join-Path (Join-Path ([string]$env:APPDATA) "Claude") "claude-code-sessions" }
    $homeDir = if ($DesktopHomeDir) { $DesktopHomeDir } else { [string]$HOME }

    $lines = @("  fallback source: the Steward's status.json at " + (Get-Folded $statusPath) +
        ". This is NOT a statusLine reading. It carries its own age and the Steward's own TTL.")
    function Unknown([string]$Why) { return $lines + "  fallback verdict: UNKNOWN -- $Why" }

    # THE STEWARD'S FILE FIRST. It is small, and a missing or foreign-schema file ends the read before
    # the login record, which runs to 100 KB and more of project history, is parsed at all.
    if (-not (Test-Path -LiteralPath $statusPath)) { return Unknown "the Steward has never written this file" }
    $doc = Read-JsonDictionary $statusPath
    if (-not $doc) { return Unknown "the file is present and nothing readable came out of it" }
    if ([string]$doc.version -ne "3") {
        return Unknown ("its schema version is '" + (Get-Folded $doc.version 20) + "', and this hook reads only version 3")
    }

    $who = Resolve-StewardPool $loginPath $sessionsDir $homeDir
    if ($who.why) { return Unknown $who.why }
    $org = $who.org
    $acct = $who.acct
    $key = if ($org) { $org } else { "acct:$acct" }
    # watch.py's own label, "org <8>" or "account <8>", so a text search finds both banners.
    $pool = if ($org) { "org " + (Get-Prefix $org 8) } else { "account " + (Get-Prefix $acct 8) }

    $entry = $null
    if ($doc.pools -is [System.Collections.IDictionary]) { $entry = $doc.pools[$key] }
    if ($entry -isnot [System.Collections.IDictionary]) {
        return Unknown "the Steward has no entry for pool $pool, named by $($who.how)"
    }
    # The key matched; the entry must SHOW it agrees, compared case-sensitively as watch.py's keys are.
    # Fail closed: an entry that names another org or account, or names none where this session has
    # one, is refused rather than read as this session's headroom.
    if (($org -and (Get-Folded $entry.org 80) -cne $org) -or ($acct -and (Get-Folded $entry.account 80) -cne $acct)) {
        return Unknown "the entry under pool $pool does not name this session's account, so it was read and refused"
    }

    # watch.py's _is_fresh: a missing or zero ttl means TTL_OK (`entry.get("ttl") or TTL_OK`), the age
    # must be non-negative and under the TTL, and a stored projection must not have run out. Stricter
    # in one direction only: a value Python would coerce from a string, or a NaN, is refused here.
    $ts = Get-Finite $entry.ts
    $ttl = Get-Finite $entry.ttl
    if ($null -eq $ts) { return Unknown "the entry for pool $pool carries no read time" }
    if ($null -eq $entry.ttl -or $ttl -eq 0) { $ttl = 300.0 }
    if ($null -eq $ttl) { return Unknown "the entry for pool $pool carries a TTL that is not a number" }
    $ageSec = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 - $ts
    if ($ageSec -lt 0) { return Unknown "the entry for pool $pool is dated in the FUTURE -- a bad timestamp" }
    $ageMin = Format-Number "0.0" ($ageSec / 60)
    $ttlMin = Format-Number "0.#" ($ttl / 60)
    if ($ageSec -ge $ttl) {
        return Unknown ("the entry for pool $pool is $ageMin min old, past the Steward's own TTL of " +
            "$ttlMin min, so it is not projected from")
    }
    $burn = @($entry.burn)
    if ($null -ne $entry.burn -and $burn.Count -eq 3) {
        $left = Get-Finite $burn[1]
        if ($null -eq $left -or $left - $ageSec / 60 -le 0) {
            return Unknown "the Steward's own projection for pool $pool has run out, so the stored numbers are past"
        }
    }
    if ((Get-Folded $entry.kind 20) -ne "reading") { return Unknown "the Steward's own entry for pool $pool is not a reading" }

    # A desktop-sourced entry carries a sample that was already sample_age seconds old when the Steward
    # read it (watch.py _read_pool), so the data is older than the read.
    $dataAge = $ageMin
    if ((Get-Folded $entry.source 20) -eq "desktop") {
        $sample = Get-Finite $entry.sample_age
        $dataAge = if ($null -eq $sample -or $sample -lt 0) { "UNKNOWN" } else { Format-Number "0.0" (($ageSec + $sample) / 60) }
    }

    # Only the weekly level: an entry may still name other windows, and they are ignored. watch.py
    # _view refuses an entry with no percentages at all; a READ verdict over no number would be a
    # verdict with no measurement under it.
    $v = Get-Finite $entry.levels.weekly
    if ($null -eq $v) { return Unknown "the Steward's entry for pool $pool carries no percentages for the weekly window" }
    return $lines + "  fallback verdict: READ, not graded here -- pool $pool, named by $($who.how)" +
        ("  steward 7d  " + (Format-Number "0.0" $v).PadLeft(5) + "% used   [data $dataAge min old; " +
            "read $ageMin min ago by the Steward; its TTL is $ttlMin min]")
}

# WHICH POOL THE STEWARD WOULD NAME FOR THIS SESSION, in watch.py main()'s order. Returns @{org; acct;
# how}, or @{why} when no pool can be named. The header says why each branch is what it is.
function Resolve-StewardPool([string]$LoginPath, [string]$SessionsDir, [string]$HomeDir) {
    $global = ", so only the desktop app's current account is left, which is a global signal and not this session's"
    $desktop = Test-DesktopEntrypoint
    if ($desktop) {
        $rec = Find-DesktopSessionRecord $SessionsDir $HomeDir
        if ($rec) { return $rec }
        if (-not $env:CLAUDE_CONFIG_DIR) {
            return @{ why = "the desktop app has no record of this session and no config root is pinned$global" }
        }
    }
    $login = Read-JsonDictionary $LoginPath
    if (-not $login) { return @{ why = "no readable login record at " + (Get-Folded $LoginPath) + ", so no pool can be named" } }
    $org = Get-Folded $login.oauthAccount.organizationUuid 80
    $acct = Get-Folded $login.oauthAccount.accountUuid 80
    if (-not $org -and -not $acct) { return @{ why = "the login record names no account, so no pool can be named" } }
    # watch.py main() falls through to the app's current org whenever a Desktop session still has no
    # org, so an account-only key is never the Steward's answer there.
    if ($desktop -and -not $org) { return @{ why = "the login record names no organization$global" } }
    # watch.py's _cli_pool_selfcheck: a login record that disagrees with itself cannot name a pool.
    # watch.py runs it on the pinned-Desktop branch only; this hook runs it on the SDK branch too,
    # because a record that contradicts itself names no pool for any client.
    $billed = Get-Folded $login.cachedUsageUtilization.accountUuid 80
    if ($acct -and $billed -and $acct -cne $billed) {
        return @{ why = ("the login record disagrees with itself (oauthAccount names account " +
                (Get-Prefix $acct 8) + ", cachedUsageUtilization names " + (Get-Prefix $billed 8) +
                "), so it cannot name this pool") }
    }
    return @{ org = $org; acct = $acct; how = "this config root's login record" }
}

# watch.py _session_records: every local_*.json two levels under each root, newest first, at most 400
# across all roots together. The roots are $Dir (the app-wide %APPDATA%\Claude\claude-code-sessions)
# and every <home>\.claude-desktop-*\claude-code-sessions. Measured by watch.py on 2026-11-02, the
# app-wide directory no longer exists and the records live per account, so scanning it alone found no
# record for any session. Each root is scanned once, keyed as watch.py keys it, normcase(abspath): the
# full path, without a trailing separator, in lower case. A root that is absent is skipped.
function Get-DesktopSessionRecordFiles([string]$Dir, [string]$HomeDir) {
    $roots = [System.Collections.Generic.List[string]]::new()
    if ($Dir) { $roots.Add($Dir) }
    if ($HomeDir -and (Test-Path -LiteralPath $HomeDir -PathType Container)) {
        # -Force here and below because Python's glob skips a dot-named item, never one with the Hidden
        # attribute. Sorted ordinally, as watch.py's sorted() sorts its roots.
        $found = [string[]]@(Get-ChildItem -LiteralPath $HomeDir -Directory -Force -Filter ".claude-desktop-*" |
            ForEach-Object { Join-Path $_.FullName "claude-code-sessions" })
        [Array]::Sort($found, [StringComparer]::Ordinal)
        foreach ($r in $found) { $roots.Add($r) }
    }
    # The key is built here rather than through _hookinput.ps1's ConvertTo-CcxNormPath, because this
    # fallback runs whether or not that helper file is present.
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $files = foreach ($root in $roots) {
        try { $key = [System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetFullPath($root)).ToLowerInvariant() } catch { continue }
        if (-not $seen.Add($key)) { continue }
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        # watch.py's glob is */*/local_*.json: each * skips a name that starts with a dot, and the last
        # part matches a directory too, which counts toward the cap and is skipped when read below.
        Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object { -not $_.Name.StartsWith(".") } |
            Get-ChildItem -Directory -Force | Where-Object { -not $_.Name.StartsWith(".") } |
            Get-ChildItem -Filter "local_*.json" -Force
    }
    # -Stable, because watch.py's list.sort is stable: a tie keeps root order, then listing order.
    return @($files | Sort-Object LastWriteTimeUtc -Descending -Stable | Select-Object -First 400)
}

# watch.py _desktop_pool: the record whose cliSessionId is this session's id, among the records above.
# Its two parent directories ARE the identity. The raw text is searched before any parse, so a scan
# that finds nothing parses nothing.
function Find-DesktopSessionRecord([string]$Dir, [string]$HomeDir) {
    $sid = if ($SessionId) { $SessionId } else { [string]$env:CLAUDE_SESSION_ID }
    if (-not $sid) { return $null }
    foreach ($f in (Get-DesktopSessionRecordFiles $Dir $HomeDir)) {
        $raw = $null
        try { $raw = [System.IO.File]::ReadAllText($f.FullName) } catch { continue }
        if (-not $raw -or -not $raw.Contains($sid)) { continue }
        $rec = $null
        try { $rec = $raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { continue }
        if ($rec -is [System.Collections.IDictionary] -and [string]$rec.cliSessionId -ceq $sid) {
            return @{
                org  = Get-Folded $f.Directory.Name 80
                acct = Get-Folded $f.Directory.Parent.Name 80
                how  = "the desktop app's record for this session"
            }
        }
    }
    return $null
}

# -AsHashtable IS REQUIRED, NOT STYLE. A real .claude.json carries project keys that differ only by
# case, and plain ConvertFrom-Json throws on them -- measured on this box's own login record, where it
# made every root read "no readable login record". Returns $null for anything but a JSON object.
function Read-JsonDictionary([string]$Path) {
    $d = $null
    try { $d = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { }
    if ($d -is [System.Collections.IDictionary]) { return $d }
    return $null
}

function Get-Prefix([string]$Text, [int]$Length) { $Text.Substring(0, [math]::Min($Length, $Text.Length)) }

# A number out of a file, or $null when it is absent, not numeric, NaN or infinite. Python's json.dump
# writes NaN and Infinity, so the Steward's file can carry either.
#
# ONLY A JSON NUMBER COUNTS. `$null -as [double]` and `"" -as [double]` are both 0 in PowerShell, so a
# missing key would otherwise read as a confident zero.
function Get-Finite($Value) {
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [bool]) { return $null }
    $d = $Value -as [double]
    if ($null -eq $d -or -not [double]::IsFinite($d)) { return $null }
    return $d
}

# UNKNOWN IS STILL AN INJECTION. Exiting quietly on a failed read would leave the session with no
# reading and no indication that a reading was attempted, which is the state this hook exists to end.
function Write-Unknown([string]$Detail, [string[]]$Extra = @()) {
    Write-Context (@(
            $HEAD
            "  verdict: UNKNOWN -- $Detail"
            $Extra
            "  UNKNOWN is not zero headroom and it is not full headroom. It is no measurement."
            "  Spawn on your own judgment, and expect a cutoff to be possible at any point."
            @(Get-StewardFallback)
        ) -join "`n") "UNKNOWN"
}

# UNAVAILABLE IS NOT UNKNOWN, AND ROUTING IT THROUGH Write-Unknown WOULD BE A LIE IN THE SAFE-LOOKING
# DIRECTION. The line above says UNKNOWN "is no measurement" and tells the session to use its own
# judgment -- which is exactly the wrong instruction for an account that has no subscription, because
# the honest reading is a hard zero and there is no judgment call left to make. The reader's own
# distinction between exit 20 and 21 is preserved here rather than collapsed at the last hop.
function Write-Unavailable([string]$Reason, [string]$Account) {
    $lines = @($HEAD)
    if ($Account) { $lines += "  account: $Account" }
    $lines += @(
        "  verdict: UNAVAILABLE -- this account has no subscription. There is no pool to spend."
        "  reason: $Reason"
        "  This is a MEASUREMENT, not a gap: it is zero spendable capacity, not an unread number."
        "  Do not send work here, and do not read a quiet publish directory under it as spare capacity."
    )
    Write-Context ($lines -join "`n") "UNAVAILABLE"
}

# --- which tool is this ---------------------------------------------------------------------------

$raw = ""
try { if ([Console]::IsInputRedirected) { $raw = [Console]::In.ReadToEnd() } } catch { $raw = "" }

$toolName = $null
# The session id names the desktop app's record for this session; the Steward fallback reads it.
$SessionId = $null
# Set only inside a subagent; it keys the repeat check apart from the parent context's.
$AgentId = $null
if ($raw) {
    # -AsHashtable: tool_input is the caller's JSON, and keys in it that differ only by case would make
    # the plain parse throw and lose the session id with it.
    try {
        $p = $raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        if ($p -is [System.Collections.IDictionary]) {
            if ($p.ContainsKey("tool_name")) { $toolName = [string]$p["tool_name"] }
            if ($p.ContainsKey("session_id")) { $SessionId = [string]$p["session_id"] }
            if ($p.ContainsKey("agent_id")) { $AgentId = [string]$p["agent_id"] }
        }
    }
    catch { }
}

# A NAME WE CAN READ DECIDES; A NAME WE CANNOT READ DOES NOT VETO. The matcher already selected this
# call, so an unparseable payload is not evidence that this is the wrong moment -- and treating it as
# one would disarm the hook silently, which is the failure mode being fixed rather than reproduced.
if ($toolName) {
    $isSpawn = ($SPAWN_TOOLS -contains $toolName) -or ($toolName -like "*spawn_task*")
    if (-not $isSpawn) { exit 0 }
}

# --- read what the collector wrote ----------------------------------------------------------------

if (-not (Test-Path -LiteralPath $UsageScript)) {
    Write-Unknown ("the usage reader is missing at " + (Get-Folded $UsageScript) +
        ", so nothing was read. This is a broken probe, not an all-clear.")
}

# Not $args: that name is automatic, and a script that writes to it is one refactor away from a
# binding surprise that is invisible at the call site.
$readerArgs = @("-NoProfile", "-NonInteractive", "-File", $UsageScript, "-Json", "-MaxAgeMinutes", $MaxAgeMinutes)
if ($StateDir) { $readerArgs += @("-StateDir", $StateDir) }

$out = $null
try { $out = & pwsh @readerArgs 2>$null }
catch {
    Write-Unknown ("the usage reader could not be run: " + (Get-Folded $_.Exception.Message))
}

# EMPTY STDOUT IS NOT A READING. The reader's contract is a JSON document on every path, including
# every failure, so nothing at all means it never produced a verdict -- a killed process, a broken
# copy, a refused invocation. Folding that into "no data" would report a probe that never ran as a
# pool that was measured.
$text = (@($out) -join "`n").Trim()
if (-not $text) {
    Write-Unknown "the usage reader produced no output at all, so nothing was measured"
}

$j = $null
try { $j = $text | ConvertFrom-Json -ErrorAction Stop } catch { }
if (-not $j) {
    Write-Unknown "the usage reader's output was not readable JSON, so nothing was measured"
}

# --- render ---------------------------------------------------------------------------------------

$state = Get-Folded $j.state
if (-not $state) { $state = "UNKNOWN" }

# BEFORE THE WINDOW CHECK BELOW, because an UNAVAILABLE document deliberately carries NO seven_day key
# -- so leaving this until after it would send every cancelled account down the "the reader returned no
# window readings" path and report a known zero as an unread number.
if ($state -eq "UNAVAILABLE") {
    $why = Get-Folded $j.reason
    if (-not $why) { $why = "no reason recorded" }
    Write-Unavailable $why (Get-Folded $j.config_root)
}

# WHICH FILE WAS ACTUALLY LOOKED AT. The reader reports `path` when it found nothing and `state_dir`
# when it found something; either way the session should be told where the number came from, because
# a per-root publish path means "the account" is a directory, not a global.
$latestPath = $null
if ($j.PSObject.Properties.Name -contains "path" -and $j.path) { $latestPath = [string]$j.path }
elseif ($j.PSObject.Properties.Name -contains "state_dir" -and $j.state_dir) {
    $latestPath = Join-Path ([string]$j.state_dir) "latest.json"
}
elseif ($StateDir) { $latestPath = Join-Path $StateDir "latest.json" }

# NO WINDOWS MEANS THE READER REFUSED THE WHOLE DOCUMENT -- nothing published, a foreign root, or a
# config root it could not resolve. Its own reason is the honest text; the source test below is what
# separates "nobody ever published" from "something is there and it did not survive the read".
if (-not $j.seven_day) {
    $why = Get-Folded $j.reason
    if (-not $why) { $why = "the reader returned no window readings" }
    # A REFUSAL IS NOT AN UNREADABLE FILE, and saying so would be a confidently wrong diagnosis of a
    # correctly working guard. The reader stamps a cross-root refusal FOREIGN, so that case is
    # separated on the stamp rather than on the wording of a sentence.
    $where = "the source path is unknown"
    if ($latestPath) {
        if ((Get-Folded $j.provenance) -eq "FOREIGN") {
            $where = "the source at " + (Get-Folded $latestPath) + " was read and refused"
        }
        elseif (Test-Path -LiteralPath $latestPath) {
            $where = "a file IS present at " + (Get-Folded $latestPath) + " and nothing readable came out of it"
        }
        else {
            $where = "nothing has ever published to " + (Get-Folded $latestPath)
        }
    }
    Write-Unknown "$why ($where)" @(Get-CauseNote $j)
}

# The countdown, truncated as the status line's is, from usage.ps1's seconds_to_reset. Never from
# minutes_to_reset: that one is rounded for the run-out bands, so 59m50s would print 1h00m (BACKLOG #5877).
function Get-ResetText($w) {
    # A missing, non-numeric or non-finite value means no reset time was read, so nothing is printed.
    # The test is -lt 0, not -le 0: a reset already passed never reaches here as 0, so 0 is the live
    # last second. Floored first, so -0.4 is a passed reset rather than a rounded 0.
    $s = Get-Finite $w.seconds_to_reset
    if ($null -eq $s) { return "" }
    $s = [math]::Floor($s) -as [long]; if ($null -eq $s -or $s -lt 0) { return "" }
    $m = [long][math]::Floor($s / 60)
    return ("   resets in {0}h{1:00}m" -f [math]::Floor($m / 60), ($m % 60))
}

function Format-Window($w) {
    $label = "  7d "
    # A FLOOR PRINTS ITS NUMBER: the reader says the window has reached at least this, and the gate may be
    # halting on it. A bare UNKNOWN here would hide the one fact that explains the halt.
    if ($null -ne $w.level_floor -and $null -ne $w.used_percentage) {
        $line = if ($w.dated_ahead -eq $true) {
            "$label at least {0:0.0}% used   [dated {1} min in the future: this machine's clock looks wrong, so fix the clock]" -f ([double]$w.level_floor), [math]::Abs([double]$w.reading_age_min)
        }
        else { "$label at least {0:0.0}% used   [confirmed {1} min ago; a stale reading whose reset is still ahead]" -f ([double]$w.level_floor), $w.reading_age_min }
        $line += (Get-ResetText $w)
        # A run-out projected beside the floor is the reason the verdict is CRITICAL, so it is printed too.
        if ([string]$w.state -eq "CRITICAL") { $line += "   CRITICAL -- " + (Get-Folded $w.reason 200) }
        return $line
    }
    if ([string]$w.state -eq "UNKNOWN" -or $null -eq $w.used_percentage) {
        return "$label UNKNOWN -- " + (Get-Folded $w.reason)
    }
    # THE AGE IS NOT AN ORNAMENT ON THE PERCENTAGE, so it is printed in the same clause and never
    # dropped when it is null: an undated number is worth less than no number.
    $age = if ($null -ne $w.reading_age_min) { "confirmed {0} min ago" -f $w.reading_age_min } else { "age UNKNOWN" }
    $line = "$label {0,5:0.0}% used   [{1}]" -f ([double]$w.used_percentage), $age
    $line += (Get-ResetText $w)
    if ([string]$w.state -in @("WARN", "CRITICAL")) {
        $line += "   " + [string]$w.state + " -- " + (Get-Folded $w.reason 160)
    }
    return $line
}

$lines = @($HEAD)
$account = Get-Folded $j.config_root
if ($account) { $lines += "  account: $account" }
$lines += "  verdict: $state"
$lines += (Format-Window $j.seven_day)

# PROVENANCE UNVERIFIED IS SAID OUT LOUD. The publisher recorded no CLAUDE_CONFIG_DIR, so the guard
# that keeps another account's headroom out of this reading could not run. That is a different fact
# from a failed guard, and only one of them is an error -- but a session spawning on the number is
# entitled to know which one it has.
if ((Get-Folded $j.provenance) -eq "UNVERIFIED") {
    $lines += "  provenance: UNVERIFIED -- the publisher recorded no config root, so the cross-account guard could not run"
}

# A READING THAT CAME BACK UNKNOWN GETS ITS CAUSE, for the same reason the no-window path does. SO DOES
# A FLOOR, WHATEVER ITS VERDICT, AND SO DOES A STALE READING CRITICAL BY A PROJECTED RUN-OUT. Each is a
# stale number, and the verdict can be CRITICAL, so testing UNKNOWN alone would leave a session the gate
# has halted with no word of why, or that nothing it does can refresh the file.
# NOT A FRESH READING WHOSE RATE THE READER REFUSED (BACKLOG #5494): usage.ps1 sets rate_refused only on
# a fresh one, so its UNKNOWN is no unconfirmed number, unless the wiring is what made it UNKNOWN; an
# explicit -StateDir is exempt from the wiring, as it is in usage.ps1.
$staleAge = $j.seven_day.reading_age_min -as [double]
$freshRefusal = $j.seven_day.rate_refused -and ($StateDir -or (Get-Folded $j.statusline_state 60) -in @("WIRED_HERE", "WIRED_POWERSHELL_SOURCE"))
$unconfirmed = ($state -eq "UNKNOWN" -and -not $freshRefusal) -or $null -ne $j.seven_day.level_floor -or
    ($null -ne $j.seven_day.reading_age_min -and $staleAge -gt $MaxAgeMinutes)
if ($unconfirmed) {
    $lines += @(Get-CauseNote $j)
}

$advice = Get-Folded $j.advice
if ($advice) { $lines += "  $advice" }
$lines += "  $AGE_NOTE"
# AFTER the age note, which is about the statusLine reading and does not apply to the fallback.
if ($unconfirmed) { $lines += @(Get-StewardFallback) }

Write-Context ($lines -join "`n") $state
