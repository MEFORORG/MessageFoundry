# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
# SessionStart hook, scoped to the `compact` source: put back the facts a compaction destroys.
#
# WHAT A COMPACTION TAKES. The seat, the goal, the brief, which ledger numbers this worktree holds,
# and whether the work is pushed. All of that lives in the conversation, and a compaction summarises
# the conversation. seat-declare-prompt.ps1 asks for a declaration once, at a cold start, and never
# fires again -- so after a compaction the seat is undeclared IN CONTEXT even though it declared
# perfectly well an hour ago, and it has no idea it is holding an unfiled allocation that burns if
# the worktree is removed.
#
# WHY IT READS RATHER THAN ASKS. At a cold start the right move is to ask, because nothing is known
# yet and a machine that invents a goal writes a record that looks declared and says nothing. After
# a compaction the declaration usually ALREADY EXISTS on disk; the compaction dropped it from
# context, not from the record. So this hook reads the record back. That is a restatement of a
# stated intent, not an invented one, and the distinction is the same one seat-declare-prompt.ps1
# draws in its own header. Adopted from gastown, which registers its `prime --hook` primer for this
# reason (BACKLOG #1453).
#
# ---------------------------------------------------------------------------------------------
# THIS HOOK RAN ON THE WRONG EVENT FOR ITS WHOLE LIFE AND PUT NOTHING BACK. Recorded here because
# the failure was silent from both ends and the next author will reach for the same wiring.
#
# It was registered on PreCompact and emitted
#     {"hookSpecificOutput":{"hookEventName":"PreCompact","additionalContext":"..."}}
# The harness REJECTED that on every fire. Measured live 2026-09-15:
#     Hook JSON output validation failed - hookSpecificOutput.hookEventName:
#     expected one of "PreToolUse" | "UserPromptSubmit" | "UserPromptExpansion" |
#     "SessionStart" | "Setup" | "PreModelSwitch" | ...
# PreCompact is a real EVENT. It is not an accepted hookSpecificOutput.hookEventName. So the reprime
# text never reached context once, and it surfaced only because the rejection notice happened to
# echo the payload into a transcript somebody was reading.
#
# THE EVENT WAS THE DEEPER HALF, so repairing the payload alone would have shipped a second dud.
# PreCompact fires BEFORE the summary is written, which makes anything it adds to context exactly
# what the compaction then summarises away -- self-defeating by construction. The vendor
# documentation agrees from the other side: exit-0 stdout is added to context for UserPromptSubmit,
# UserPromptExpansion, SessionStart and PostModelSwitch, PreCompact is in none of those lists, and
# no context-injection schema is documented for it at all. That documentation names this very
# repair: use a SessionStart hook on the `compact` source to re-inject context after a compaction.
#
# SO THE OUTPUT IS NOW PLAIN TEXT ON STDOUT, exit 0 -- the form seat-declare-prompt.ps1 has always
# used at SessionStart, and the form measured landing in context on the same day.
#
# WHY THE SOURCE GUARD IS IN THIS SCRIPT RATHER THAN IN A MATCHER. The documented alternative is a
# `"matcher": "compact"` on the settings row. No SessionStart matcher has ever been used in this
# repository and whether this harness honours one is UNMEASURED, while the no-matcher row is
# measured to fire on a compaction. Picking the unmeasured spelling would risk re-shipping the very
# defect above: a hook that reads as wired and never runs. So the row stays match-all and the
# scoping lives here, where a test can drive it. Adding the matcher later stays safe -- this guard
# holds either way, and the two agreeing is the belt-and-braces shape usage-headroom-inject.ps1
# already uses with its own $SPAWN_TOOLS guard.
#
# THE GUARD FAILS OPEN, ON PURPOSE. It goes quiet only when it can POSITIVELY read a payload saying
# this is not a compaction restart. An absent or unparseable payload speaks anyway, because a hook
# that says something unnecessary is a nuisance somebody notices, and a hook that silently says
# nothing is the defect this file exists to record.
#
# LEGIBLE SILENCE. If no declaration is found, this hook says so rather than saying nothing, and
# repeats the declare command. "Never declared" and "declared, then compacted away" have opposite
# fixes and must not both render as blank.
#
# THIS HOOK MUST NEVER FAIL THE TURN. It exits 0 on every path.
#
# WIRING IS ASSERTED, in tests/test_precompact_reprime_hook.py, against .claude/settings.json. This
# header used to say wiring was left unasserted on purpose, because the matcher is settings.json's
# property and not this file's. That much is true, and it is why the check lives in a test rather
# than in this script -- but "not asserted here" got read as "not asserted", and nothing anywhere
# checked the event or the payload. That is how a hook ships dead.
# See docs/WORKTREES.md.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-Age {
    # A negative age is not a small age. It means this session's clock and the record's disagree, and
    # rounding it to "0.0 days" would hide the one fault in this line worth reporting.
    param([timespan]$Span)
    if ($Span.TotalSeconds -lt 0) {
        return 'declared in the FUTURE -- this session and the record disagree on the clock'
    }
    if ($Span.TotalHours -lt 1) { return "$([math]::Round($Span.TotalMinutes)) minutes old" }
    if ($Span.TotalDays -lt 1) { return "$([math]::Round($Span.TotalHours, 1)) hours old" }
    return "$([math]::Round($Span.TotalDays, 1)) days old"
}

function ConvertTo-OneLine {
    # Record text goes into model context, so a line break inside a field could forge a SEAT or GOAL
    # line of its own. alloc.ps1 folds titles for the same reason (BACKLOG #1040).
    param([string]$Text)
    return $Text -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+', ' '
}

function Get-RecordWorktree {
    # The worktree field exactly as stored, '' unless it is a string. It is an IDENTITY, so it is never
    # folded: folding would let a record naming a different path match this tree.
    param($Record)
    if ($null -eq $Record) { return '' }
    $property = $Record.PSObject.Properties['worktree']
    if ($property -and $property.Value -is [string]) { return $property.Value }
    return ''
}

function Get-RecordText {
    # One field of a parsed record as one line of text, '' when the record has no such field or is
    # not an object. A plain `$record.field` THROWS under strict mode on a missing field or a null
    # record, and one empty file among the seats or allocations would then cost this session its
    # whole restore (BACKLOG #5865).
    param($Record, [string]$Name)
    if ($null -eq $Record) { return '' }
    $property = $Record.PSObject.Properties[$Name]
    if (-not $property) { return '' }
    return ConvertTo-OneLine ([string]$property.Value)
}

function Test-SameWorktree {
    # ORDINAL, because a culture-sensitive compare ignores zero-width and some control characters and
    # would call a different path this tree. Case and separators still fold, as they always have.
    param([string]$Left, [string]$Right)
    return [string]::Equals(($Left -replace '/', '\').TrimEnd('\'), ($Right -replace '/', '\').TrimEnd('\'),
        [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-GoalText {
    # The goal as one line, '' when it is absent, blank or not text. ConvertFrom-Json turns a goal that
    # looks like a date into a [datetime], and that is still the goal somebody stated, so the original
    # text is read back. -DateKind needs PowerShell 7.5; without it the instant is kept in ISO form.
    param($Record, [string]$Path)
    $property = $Record.PSObject.Properties['goal']
    if (-not $property) { return '' }
    $value = $property.Value
    if ($value -is [datetime] -or $value -is [datetimeoffset]) {
        $reread = $null
        try { $reread = (Read-CoordText $Path | ConvertFrom-Json -DateKind String -EA Stop).goal } catch { }
        $value = if ($reread -is [string]) { $reread } else { $value.ToString('o', [cultureinfo]::InvariantCulture) }
    }
    if ($value -isnot [string]) { return '' }
    $text = ConvertTo-OneLine $value
    if ([string]::IsNullOrWhiteSpace($text)) { return '' }
    return $text
}

function Test-AllocTombstone {
    # EXACTLY the ownerless record the retired allocator left (BACKLOG #1829), the same test
    # remove.ps1's Read-RecordFile applies. Any near miss stays a record nobody can attribute.
    param($Record)
    if ($Record -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    $t = $Record.PSObject.Properties['tombstone']
    $w = $Record.PSObject.Properties['worktree']
    $b = $Record.PSObject.Properties['branch']
    if (-not ($t -and $w -and $b)) { return $false }
    return ($t.Value -is [bool]) -and $t.Value -and
        ($w.Value -is [string]) -and ($w.Value -eq '') -and
        ($b.Value -is [string]) -and ($b.Value -eq '')
}

function Get-ListingFault {
    # One line naming the first listing error, '' when there was none. Get-ChildItem runs with
    # -EA SilentlyContinue so one bad folder cannot stop the scan, and the errors it collects are
    # what tells a partial scan from a complete one (BACKLOG #5865).
    param($Errors)
    $all = @($Errors)
    if ($all.Count -eq 0) { return '' }
    $first = $all[0]
    $what = if ($first -is [System.Management.Automation.ErrorRecord] -and $null -ne $first.TargetObject) {
        [string]$first.TargetObject
    } else { [string]$first }
    return "$($all.Count) listing error(s), first: $(ConvertTo-OneLine $what)"
}

function Get-RegistryFiles {
    # Every *.json under one registry folder, and a one-line fault when any part could not be listed.
    # Returns @{ Files; Fault }. Test-Path THROWS under -EA Stop when the folder's PARENT denies listing
    # (measured 2026-11-29), and that throw used to cost the whole block, so a throw means "list it and
    # see": a folder that is really absent then shows up as a listing error, and one that lists cleanly
    # is not reported as damaged.
    param([string]$Dir)
    $none = @{ Files = @(); Fault = '' }
    if (-not $Dir) { return $none }
    $present = $true
    try { $present = [bool](Test-Path -LiteralPath $Dir) } catch { }
    if (-not $present) { return $none }
    $listErrors = @()
    $files = @(Get-ChildItem -LiteralPath $Dir -Recurse -Filter '*.json' -File -EA SilentlyContinue -ErrorVariable listErrors)
    return @{ Files = $files; Fault = (Get-ListingFault $listErrors) }
}

function Test-RecordHostUnreadable {
    # True when the record's `host` is present but not text. coord-root.ps1 reads that as NOT
    # CHECKABLE HERE, which is not the same as another machine's: the record could be this one's.
    param($Record)
    return (Get-CoordRecordHost $Record) -ceq $script:CoordUnreadableHost
}

function ConvertFrom-ConsoleDecoded {
    # git prints UTF-8, and PowerShell decoded it in the console's code page. Re-encoding in that page
    # gives git's bytes back for most text, read here as UTF-8, so that text prints as the old console
    # write did. Bytes that are not UTF-8, and text the page cannot hold, can print differently. Only
    # for display: every comparison against a
    # record keeps the console decoding, because seat.ps1 stored its fields that way (BACKLOG #5865).
    # A RECORDED branch was folded when its record was read, and its callers fold it again after this,
    # because what comes back can hold a line break. Either fold can change the text it prints.
    param([string]$Text)
    if (-not $Text) { return $Text }
    try {
        return [System.Text.UTF8Encoding]::new($false).GetString([Console]::OutputEncoding.GetBytes($Text))
    } catch { return $Text }
}

function Write-Restore {
    # UTF-8 bytes straight to stdout, whatever the console's encoding. [Console]::Out encodes in the
    # console's OEM code page when redirected, and that page turned a non-ASCII goal into invalid
    # UTF-8 and '?' (measured 2026-11-29: 'caf' + e-acute as b'caf\x82'). Text this process read from
    # git goes through ConvertFrom-ConsoleDecoded first, so it reaches stdout as git's own bytes.
    param([string]$Text)
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text)
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($bytes, 0, $bytes.Length)
    $stdout.Flush()
}

function Get-PassedOverLines {
    # The seat records the restore read past without restoring, as lines. -Newer is set beside a
    # restored declaration, where the loop stopped at it, so every record counted then is newer.
    param([int]$Unattributed, [string]$UnattributedFile, [int]$Goalless, [string]$GoallessFile, [string]$GoallessSeat, [switch]$Newer)
    $q = if ($Newer) { 'NEWER ' } else { '' }
    if ($Unattributed -gt 0) {
        "$Unattributed $($q)seat record(s) cannot be read or name no worktree (newest: $UnattributedFile), and any"
        'of them could be this tree''s and hold a goal that supersedes what is shown here.'
    }
    if ($Goalless -gt 0) {
        $bySeat = if ($GoallessSeat) { ", seat '$GoallessSeat'" } else { '' }
        "$Goalless $($q)record(s) for this worktree carry no goal (newest: $GoallessFile$bySeat)."
        if ($Newer) { 'A later session or a later declaration may be here, so this goal may no longer be current.' }
        else { 'A session may be here that never declared, or declared a seat with no goal.' }
    }
}

function Get-DamagedLines {
    # What each kind of damage holds, as lines. The caller's own line names the first kind's newest
    # file, so only the other kind's is named here. When both kinds hold a goal, the newer goal prints
    # first, whichever kind has the newer file. A goal from an older file of its kind has that file
    # named on the next line, and the first kind's goal is always from one when it prints second.
    param($Kinds)
    $newest = $Kinds[0]
    if ($Kinds.Count -eq 2 -and $newest.Goal -and $Kinds[1].Goal -and $Kinds[1].GoalAt -lt $newest.GoalAt) {
        $Kinds = @($Kinds[1], $newest)
    }
    foreach ($kind in $Kinds) {
        if (-not [object]::ReferenceEquals($kind, $newest)) { "    also DAMAGED: $($kind.File)" }
        if (-not $kind.Goal) { continue }
        # seat.ps1 stores `branch` from git, decoded in the console's page, like this process's own read.
        # Converting it back can make a line break the record's own fold never saw, so it is folded again.
        $onBranch = if ($kind.Branch) { " (recorded on branch '$(ConvertTo-OneLine (ConvertFrom-ConsoleDecoded $kind.Branch))')" } else { '' }
        "    goal in a damaged record, UNVERIFIED$onBranch`: $($kind.Goal)"
        # The kind's newest record may hold no goal, so its goal can come from an older one.
        if ($kind.GoalAt -ne $kind.FileAt) { "    that goal is in: $($kind.GoalFile)" }
    }
}

function Get-LedgerLines {
    # The held-number block, built in one place so the normal path and the catch print the same text.
    param([string[]]$Held, [string[]]$Unreadable, [int]$Unattributed, [string]$AllocDir, [string[]]$Hostless, [string]$ListFault = '')
    if ($Held.Count -gt 0) {
        ''
        'LEDGER NUMBERS THIS WORKTREE HOLDS -- these burn permanently if the tree is removed'
        'with raw git rather than scripts/worktree/remove.ps1:'
        foreach ($h in $Held) { "    $h" }
    }
    if ($Unreadable.Count -gt 0) {
        ''
        'UNREADABLE LEDGER RECORD -- names this worktree but its filename is no number, so it may'
        'be a held allocation. Read it before removing this tree:'
        foreach ($u in $Unreadable) { "    $u" }
    }
    if ($Hostless.Count -gt 0) {
        ''
        'LEDGER RECORD WITH NO READABLE HOST -- names this worktree, so it may be a number this tree'
        'holds, but its host is not text and cannot be checked. Read it before removing this tree:'
        foreach ($x in $Hostless) { "    $x" }
    }
    if ($Unattributed -gt 0) {
        ''
        "LEDGER RECORDS NOT ATTRIBUTED: $Unattributed under $(ConvertTo-OneLine $AllocDir) cannot be read,"
        'name no worktree or name no readable host, so any of them could be this tree''s. Check before removing it.'
    }
    if ($ListFault) {
        ''
        "LEDGER RECORDS NOT ALL LISTED: under $(ConvertTo-OneLine $AllocDir), $ListFault."
        'Numbers in a folder that could not be read are not shown, and this tree may hold some.'
    }
}

function Get-WorkLines {
    # Whether the work is safe. Its own function so a throw earlier in the restore still reports it.
    param([string]$Branch)
    if (-not $Branch) { $Branch = (& git rev-parse --abbrev-ref HEAD 2>$null) }
    $dirty = @(& git status --porcelain 2>$null | Where-Object { $_ }).Count
    $unpushed = (& git rev-list --count HEAD --not --remotes --tags 2>$null)
    ''
    "BRANCH: $(ConvertFrom-ConsoleDecoded $Branch) -- $dirty uncommitted file(s), $unpushed commit(s) on no remote or tag."
    if ([int]($unpushed | ForEach-Object { $_ }) -gt 0 -or $dirty -gt 0) {
        'Commit and push before the context gets any tighter. An unpushed branch is lost work.'
    }
}

# ---- scope: a compaction restart, and nothing else --------------------------------------------
# Read before any other work, so the common case (a cold start) costs one JSON parse and exits.
$hookSource = ''
$hookEvent = ''
$hookCwd = ''
try {
    if ([Console]::IsInputRedirected) {
        # UTF-8 bytes, not the console code page, so a non-ASCII `cwd` survives the read.
        $raw = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false)).ReadToEnd()
        if ($raw) {
            $payload = $raw | ConvertFrom-Json -ErrorAction Stop
            $names = $payload.PSObject.Properties.Name
            if ($names -contains 'source' -and $payload.source) {
                $hookSource = [string]$payload.source
            }
            if ($names -contains 'hook_event_name' -and $payload.hook_event_name) {
                $hookEvent = [string]$payload.hook_event_name
            }
            if ($names -contains 'cwd' -and $payload.cwd) { $hookCwd = [string]$payload.cwd }
        }
    }
} catch {
    # An unreadable payload is the fail-open case: both discriminators stay empty and the hook speaks.
}

# THE PROPERTY IS "NOT A COMPACTION", NOT A LIST OF THE STARTS THAT ARE NOT ONE. The harness ships at
# least `startup`, `resume`, `clear`, `compact` and `fork`, and an equality test against `compact`
# covers every one of them plus whatever is added next; enumerating the others would be a list that
# is one short the day it grows. Those other starts are seat-declare-prompt.ps1's, and a reprime
# during one would report a seat the session has not chosen yet.
#
# A payload naming any event other than SessionStart is a leftover registration somewhere else, and
# it must stay quiet: its stdout does not reach context, so the work is wasted either way.
if ($hookSource -and $hookSource -ne 'compact') { exit 0 }
if ($hookEvent -and $hookEvent -ne 'SessionStart') { exit 0 }

# EVERY GIT READ BELOW RESOLVES FROM THE SESSION'S OWN DIRECTORY, which is the payload `cwd`. Under
# the desktop app this process starts in the PRIMARY checkout: measured 2026-10-12, the app passes
# `--project-config-root <primary>`, and a hook's working directory followed it. This hook then
# restored the primary's seat and goal into a worktree session's context, beside that worktree's
# own role card.
if ($hookCwd -and (Test-Path -LiteralPath $hookCwd -PathType Container)) {
    try { Set-Location -LiteralPath $hookCwd } catch { }
}

# Dot-sourced AFTER the guard, so a cold start never pays for it. config-roots.ps1 is a
# definitions-only library with no load-time I/O, which is what makes that safe inside a hook.
# DO NOT restate its rule here. The age line below was briefly a THIRD copy of ConvertTo-UtcDateTime,
# and the copy was the weakest of the three -- it dropped the [datetimeoffset] arm and the
# DateTimeOffset parse. That function's own docstring says why one place to change it is the
# difference between a fix and a hunt, and fleet.ps1's Get-AgeHours records the same measurement.
$rootsLib = Join-Path (Split-Path $PSScriptRoot -Parent) 'coord\config-roots.ps1'
if (Test-Path -LiteralPath $rootsLib) { . $rootsLib }
# Same contract: definitions only. seats/ and alloc/ are SHARED kinds and come from it.
$coordRootLib = Join-Path (Split-Path $PSScriptRoot -Parent) 'coord\coord-root.ps1'
if (Test-Path -LiteralPath $coordRootLib) { . $coordRootLib }
# codex-seats/ is read even with no resolver, so the record reader needs a plain stand-in there.
if (-not (Get-Command Read-CoordText -ErrorAction SilentlyContinue)) {
    function Read-CoordText([string]$Path) { Get-Content -LiteralPath $Path -Raw -ErrorAction Stop }
}

# Outside the try, so the catch below can still print what was gathered before a throw.
$lines = @()
$held = @()
$unreadable = @()
$unattributed = 0
$hostless = @()
$allocListFault = ''
$ledgerScanned = $false
$allocDir = ''
$branchNow = ''
$banner = "[precompact] Restoring what this compaction is about to drop.`n"
$declareCmd = '    pwsh -NoProfile -File scripts\coord\seat.ps1 -Declare -Seat <role> -Goal "<one line>"'
try {
    $common = (& git rev-parse --path-format=absolute --git-common-dir 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $common) { exit 0 }
    $common = $common.Trim()
    $coord = Join-Path $common 'mefor-coord'

    $top = (& git rev-parse --path-format=absolute --show-toplevel 2>$null)
    if (-not $top) { exit 0 }
    $top = $top.Trim()

    # seats/ and alloc/ live on the SHARED root (docs/COORD-SHARED-ROOT.md). One probe answers both,
    # since the resolver puts every shared kind on one root. A root that does not answer drops only
    # those two blocks, with a line saying so; the branch and dirty-tree lines below still print,
    # because a reprime that vanished whole would read as "nothing to restore".
    # A missing resolver is a skip with a note, never a read of the local root: that local read would
    # be a second definition of "where" (coord-root.ps1's header), and wrong once a root is configured.
    $sharedRoot = $null
    $sharedError = "$coordRootLib is missing, so the coordination root could not be resolved"
    $haveResolver = [bool](Get-Command Resolve-CoordSharedRoot -ErrorAction SilentlyContinue)
    if ($haveResolver) {
        $sr = Resolve-CoordSharedRoot -From $top -LocalRoot $coord
        if ($sr.Error) { $sharedError = ConvertTo-OneLine ([string]$sr.Error) }
        else { $sharedError = ''; $sharedRoot = $sr.Path }
    }
    # Nothing to restore when neither root holds any state. Checked AFTER the shared root is known,
    # because on a shared root the local one may never have been created. A root that did not answer
    # is not "nothing": that case goes on to say so below.
    if (-not $sharedError -and -not (Test-Path -LiteralPath $coord) -and
        -not ($sharedRoot -and (Test-Path -LiteralPath $sharedRoot))) { exit 0 }

    # Read the branch BEFORE the declaration block: it is the discriminator that decides whether a
    # record found by path actually belongs to this session, not just a fact reported at the end.
    $branchNow = (& git rev-parse --abbrev-ref HEAD 2>$null)
    if ($branchNow) { $branchNow = $branchNow.Trim() }

    # ---- the declaration -------------------------------------------------------------------
    # Newest record for THIS worktree that actually carries a goal. Records are per-episode, so a
    # box can hold many and only some are declared; taking the newest DECLARED one is what restores
    # intent rather than the most recent heartbeat.
    $seatsDir = if ($sharedRoot) { Join-Path $sharedRoot 'seats' } else { $null }
    # codex-seats/ is not a shared kind; it stays on the local root.
    if ($env:KORUS_AGENT -eq 'codex') { $seatsDir = Join-Path $coord 'codex-seats' }
    $declared = $null
    $declaredGoal = ''
    # Records for this tree that were rejected as damaged, so that "none usable" is not reported as
    # "never declared". The newest goal of each kind is still shown, labelled as unverified. One kind
    # has a host that is present but not text. The other is the rest of the damage: a record with no
    # host is not damaged by that alone. With no resolver (Codex only) hosts are not read, so a host
    # that is not text is not damage there.
    # They are kept apart so that neither can hide the other's newest file or goal. FileAt and GoalAt
    # are places in the loop, which reads the newest file first, so the lower place is the newer one.
    $damagedCount = 0
    $damagedHostRead = @{ File = ''; FileAt = 0; Goal = ''; GoalFile = ''; GoalAt = 0; Branch = '' }
    $damagedHostUnread = @{ File = ''; FileAt = 0; Goal = ''; GoalFile = ''; GoalAt = 0; Branch = '' }
    # The kinds that hold a record, in the order the loop met them, so the newest file's kind is first.
    $damagedKinds = @()
    $seatUnattributed = 0
    # Records for this tree NEWER than the declaration that carry no goal: a later session that never
    # declared, or `seat.ps1 -Declare -Seat` with no -Goal. Either way the older goal may not be
    # current, so they are named beside it rather than passed over in silence (BACKLOG #5865).
    $goallessCount = 0
    $goallessFile = ''
    $goallessSeat = ''
    $seatUnattributedFile = ''
    $seatListing = Get-RegistryFiles $seatsDir
    $seatListFault = $seatListing.Fault
    if ($seatListing.Files.Count -gt 0) {
        $cands = $seatListing.Files | Sort-Object LastWriteTimeUtc -Descending
        foreach ($f in $cands) {
            # A record that does not parse or names no worktree could be this tree's, so it is counted.
            try { $j = Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop } catch {
                $seatUnattributed++
                if (-not $seatUnattributedFile) { $seatUnattributedFile = ConvertTo-OneLine $f.FullName }
                continue
            }
            $wt = Get-RecordWorktree $j
            if (-not $wt) {
                $seatUnattributed++
                if (-not $seatUnattributedFile) { $seatUnattributedFile = ConvertTo-OneLine $f.FullName }
                continue
            }
            if (-not (Test-SameWorktree $wt $top)) { continue }
            # A host that is not text cannot be checked here, so the record could be this PC's. With
            # the resolver loaded it is DAMAGE and never a declaration. Codex's filter below still applies.
            $hostUnreadable = $haveResolver -and (Test-RecordHostUnreadable $j)
            # Another PC can hold a worktree at the same path. Its record is that PC's seat, not this
            # one's. A record with no host predates the field and is this PC's.
            # Only codex-seats/ is read with no resolver loaded, and that registry is local by kind.
            if ($haveResolver -and -not $hostUnreadable -and -not (Test-CoordRecordIsHere $j)) { continue }
            # A Codex restart may not inherit the goal of a Claude session in this tree.
            if ($env:KORUS_AGENT -eq 'codex') {
                if (-not $env:KORUS_SESSION_ID) { continue }
                if (-not $j.PSObject.Properties['sessionId'] -or
                    $j.sessionId -ne "codex-$env:KORUS_SESSION_ID") { continue }
            }
            # seat.ps1 always writes the `seat` key, so a record without it is damaged and must not
            # displace a good declaration. A PRESENT null is real: `-Declare -Goal` with no -Seat.
            $hasSeat = [bool]$j.PSObject.Properties['seat']
            # seat.ps1 writes a goal as text, so a blank or non-string one is damage too.
            $goalText = Get-GoalText $j $f.FullName
            if (-not $hostUnreadable -and $hasSeat -and $goalText) { $declared = $j; $declaredGoal = $goalText; break }
            # A seat key with a null or absent goal is what seat.ps1 writes before any declaration.
            $goalField = $j.PSObject.Properties['goal']
            if (-not $hostUnreadable -and $hasSeat -and (-not $goalField -or $null -eq $goalField.Value)) {
                $goallessCount++
                if (-not $goallessFile) {
                    $goallessFile = ConvertTo-OneLine $f.FullName
                    $goallessSeat = (Get-RecordText $j 'seat').Trim()
                }
                continue
            }
            $damagedCount++
            $kind = if ($hostUnreadable) { $damagedHostUnread } else { $damagedHostRead }
            if (-not $kind.File) {
                $kind.File = ConvertTo-OneLine $f.FullName
                $kind.FileAt = $damagedCount
                $damagedKinds += $kind
            }
            if (-not $kind.Goal) {
                $kind.Goal = if ($goalText) { $goalText } else { (Get-RecordText $j 'goal').Trim() }
                if ($kind.Goal) {
                    $kind.Branch = Get-RecordText $j 'branch'
                    $kind.GoalFile = ConvertTo-OneLine $f.FullName
                    $kind.GoalAt = $damagedCount
                }
            }
        }
    }

    if ($declared) {
        $declSeat = Get-RecordText $declared 'seat'
        if (-not $declSeat) { $declSeat = '(none recorded)' }
        # A worktree OUTLIVES the session that declared in it -- directories here get re-used, and a
        # record matched on path alone can be a previous occupant's intent wearing this tree's name.
        # Restoring that as if it were current is worse than restoring nothing, because a stale goal
        # is actionable and reads as authoritative. The branch is the discriminator the fleet already
        # uses for exactly this ("the directory was re-used"), so check it before trusting the goal.
        $declBranch = Get-RecordText $declared 'branch'
        $stale = $declBranch -and $branchNow -and ($declBranch -ne $branchNow)

        $age = ''
        $declaredDisplay = ''
        if ($declared.PSObject.Properties['declaredAt'] -and $declared.declaredAt) {
            # SCOPED so the AGE degrades alone. If config-roots.ps1 is missing from a checkout, the
            # call below is an unrecognised command, and without this catch the outer handler would
            # swallow it and drop the WHOLE reprime -- seat, goal and held ledger numbers with it.
            # That is the fail-silent direction this file exists to argue against, and it is not
            # hypothetical: it happened here mid-change, and only driving the script revealed it.
            try {
                $declaredUtc = ConvertTo-UtcDateTime $declared.declaredAt
            } catch {
                $declaredUtc = $null
            }
            if ($null -ne $declaredUtc) {
                $age = ' (' + (Format-Age ((Get-Date).ToUniversalTime() - $declaredUtc)) + ')'
                # Rendered in local time WITH its offset, so it cannot be read as the other zone. The
                # stored field is a UTC instant, and printing its bare wall clock is what made an
                # already-confusing line look local.
                $declaredDisplay = $declaredUtc.ToLocalTime().ToString('yyyy-MM-ddTHH:mm:ssK')
            }
        }

        if ($stale) {
            $lines += "SEAT: a declaration exists for this DIRECTORY but it is probably NOT YOURS."
            $lines += "It was declared on branch '$(ConvertTo-OneLine (ConvertFrom-ConsoleDecoded $declBranch))'$age; this session is on '$(ConvertFrom-ConsoleDecoded $branchNow)'."
            $lines += "Worktrees get re-used, so treat the following as a previous occupant's intent"
            $lines += "and re-declare rather than adopting it:"
            $lines += "    seat: $declSeat"
            $lines += "    goal: $declaredGoal"
            $lines += $declareCmd
        } else {
            $lines += "SEAT: $declSeat"
            $lines += "GOAL: $declaredGoal"
            if ($declared.PSObject.Properties['done'] -and $declared.done) { $lines += "DONE WHEN: $(Get-RecordText $declared 'done')" }
            if ($declared.PSObject.Properties['outOfScope'] -and $declared.outOfScope) { $lines += "OUT OF SCOPE: $(Get-RecordText $declared 'outOfScope')" }
            if ($declaredDisplay) { $lines += "declared at $declaredDisplay$age" }
        }
        # Every damaged record seen here is NEWER than the declaration, so its goal may supersede it.
        if ($damagedCount -gt 0) {
            $lines += "A NEWER record naming this worktree is DAMAGED and may supersede this: $($damagedKinds[0].File)"
            if ($damagedCount -gt 1) { $lines += "    ($damagedCount newer damaged records in all)" }
            $lines += @(Get-DamagedLines $damagedKinds)
        }
        # The loop stops at the declaration, so the counts below hold only records NEWER than it.
        $lines += @(Get-PassedOverLines $seatUnattributed $seatUnattributedFile $goallessCount $goallessFile $goallessSeat -Newer)
    } elseif ($damagedCount -gt 0) {
        $lines += "SEAT: not restored. $damagedCount DAMAGED record(s) name this worktree, so a declaration may"
        $lines += "have been lost. This is not known to be the never-declared case. Newest: $($damagedKinds[0].File)"
        $lines += @(Get-DamagedLines $damagedKinds)
        $lines += @(Get-PassedOverLines $seatUnattributed $seatUnattributedFile $goallessCount $goallessFile $goallessSeat)
        $lines += 'Check it, then declare again:'
        $lines += $declareCmd
    } elseif ($sharedError -and -not $seatsDir) {
        $lines += "SEAT: not restored. The shared seat registry did not answer ($sharedError)."
    } else {
        if ($seatUnattributed -gt 0) {
            $lines += "SEAT: not declared by any readable record, but $seatUnattributed seat record(s) cannot be read or"
            $lines += "name no worktree, and any of them could be this tree's. A goal may be lost. Declare one:"
        } elseif ($seatListFault) {
            # The fault itself is named below; here it only keeps the never-declared claim unsaid.
            $lines += "SEAT: not declared by any record that could be listed. Part of the seat registry could not be"
            $lines += "read, so a goal may be lost. Declare one:"
        } else {
            $lines += "SEAT: not declared. Nothing on disk carries a goal for this worktree, so this is the"
            $lines += "'never asked or never answered' case, NOT a goal lost to compaction. Declare one:"
        }
        $lines += $declareCmd
    }
    if ($seatListFault) {
        $lines += "SEAT RECORDS NOT ALL LISTED: under $(ConvertTo-OneLine $seatsDir), $seatListFault."
        $lines += 'A declaration in a folder that could not be read was not seen, and could be newer than the above.'
    }

    # ---- ledger numbers this worktree holds ------------------------------------------------
    # This is the fact with a permanent cost attached. An allocated-but-unfiled number burns if the
    # worktree is removed, and after a compaction nobody in the session remembers holding one.
    $allocDir = if ($sharedRoot) { Join-Path $sharedRoot 'alloc' } else { '' }
    if ($sharedError) { $lines += ''; $lines += "LEDGER NUMBERS: not checked, the shared root did not answer." }
    $allocListing = Get-RegistryFiles $allocDir
    $allocListFault = $allocListing.Fault
    if ($allocListing.Files.Count -gt 0) {
        foreach ($f in $allocListing.Files) {
            # A record that does not parse or names no worktree could be this tree's. They are counted
            # rather than listed, because the registry is shared and this text costs context.
            # -NoEnumerate and the object test are how remove.ps1 reads this record: without them a
            # one-element array unwraps and reads as a normal held number.
            try { $a = Read-CoordText $f.FullName | ConvertFrom-Json -NoEnumerate -EA Stop } catch { $unattributed++; continue }
            if ($a -isnot [System.Management.Automation.PSCustomObject]) { $unattributed++; continue }
            # A host that is not text cannot be checked here, so a record naming this tree, or no tree,
            # could be this PC's held number. One naming another path is another tree on any machine.
            if (Test-RecordHostUnreadable $a) {
                $hw = Get-RecordWorktree $a
                if ([string]::IsNullOrWhiteSpace($hw)) {
                    if (-not (Test-AllocTombstone $a)) { $unattributed++ }
                } elseif (Test-SameWorktree $hw $top) {
                    $hostless += "$(ConvertTo-OneLine $f.FullName) $(Get-RecordText $a 'title')"
                }
                continue
            }
            # Another machine's allocation names a path on that machine's disk, so the same path here
            # is a different tree and the number is not this one's to lose. No `host` is this machine.
            if (-not (Test-CoordRecordIsHere $a)) { continue }
            $aw = Get-RecordWorktree $a
            if ([string]::IsNullOrWhiteSpace($aw)) {
                if (-not (Test-AllocTombstone $a)) { $unattributed++ }
                continue
            }
            # EXACT match, never a prefix. Sibling worktrees in this repo are named as extensions of
            # each other (...-cfbf59 and ...-cfbf59-connscale-ci-claim), so a prefix test claims another
            # tree's numbers as your own.
            if (-not (Test-SameWorktree $aw $top)) { continue }
            # THE FILENAME IS THE NUMBER, as alloc.ps1 records, and the body's `number` field is not, so
            # a body that lost the field still names its number. A file naming this tree with no
            # number in its name may still be a held allocation, so it is reported, never skipped.
            # ASCII digits only: `\d` also matches other scripts' digits, as alloc.ps1 warns.
            if ($f.BaseName -notmatch '\A[0-9]+\z') { $unreadable += ConvertTo-OneLine $f.FullName; continue }
            $held += "#$($f.BaseName) ($(ConvertTo-OneLine $f.Directory.Name)) $(Get-RecordText $a 'title')"
        }
    }
    $lines += @(Get-LedgerLines $held $unreadable $unattributed $allocDir $hostless $allocListFault)
    # Set only once the block is in $lines: a renderer throw must still earn the catch's caveat.
    $ledgerScanned = $true
    # Emptied once printed, so the catch below cannot print them a second time.
    $held = @()
    $unreadable = @()
    $unattributed = 0
    $hostless = @()
    $allocListFault = ''

    # ---- is the work safe ------------------------------------------------------------------
    $lines += @(Get-WorkLines $branchNow)

    # PLAIN TEXT ON STDOUT, which is what SessionStart adds to context. See the header for the
    # envelope that used to be here and why the harness threw all of it away. Raw bytes rather than
    # Write-Output, so nothing reformats or wraps the lines on the way out.
    Write-Restore ($banner + ($lines -join "`n"))
    exit 0
} catch {
    # This hook never fails a turn, but a throw must not discard what was already gathered: that
    # total loss is BACKLOG #5865. The inner try keeps a failed write from failing the turn.
    try {
        # Each step is guarded alone, so a helper that threw on the main path cannot empty this one.
        $why = [string]$_.Exception.Message
        try { $why = ConvertTo-OneLine $why } catch { $why = 'unreadable error' }
        try {
            $lines += @(Get-LedgerLines $held $unreadable $unattributed $allocDir $hostless $allocListFault)
        } catch {
            # The renderer is what threw, so the gathered facts go out plain. They are already one line.
            $lines += ''
            $lines += 'LEDGER RECORDS GATHERED BEFORE THE STOP -- held numbers, unreadable files, then no readable host:'
            foreach ($entry in @($held) + @($unreadable) + @($hostless)) { $lines += "    $entry" }
            if ($unattributed -gt 0) { $lines += "LEDGER RECORDS NOT ATTRIBUTED: $unattributed could be this tree's." }
            if ($allocListFault) { $lines += "LEDGER RECORDS NOT ALL LISTED: $allocListFault." }
        }
        # A missing ledger block must not read as "this tree holds no numbers".
        if (-not $ledgerScanned) { $lines += ''; $lines += 'LEDGER NUMBERS: not fully checked, so this tree may hold some.' }
        try { $lines += @(Get-WorkLines $branchNow) } catch { }
        $lines += ''
        $lines += "RESTORE INCOMPLETE: this hook stopped early ($why)."
        $text = $banner + ($lines -join "`n")
        # The console writer is the fallback only, so a failed UTF-8 write still prints the restore.
        try { Write-Restore $text } catch { [Console]::Out.Write($text) }
    } catch { }
    exit 0
}
