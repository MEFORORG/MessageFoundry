# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Build the owner's daily AFK-autonomy digest from the decision log, and record the owner's
    blind-sample ratings (ADR 0211; docs/AUTONOMY-PLAN.md sections 4.2 and 4.8).

.DESCRIPTION
    THE DIGEST is built from scripts/coord/decision.ps1's log alone, for one UTC day (-Day, default
    today), and holds at least: the kill switch's state; the day's decisions by class; the blind
    sample; reversals and tripwire hits; every record in the -Window tagged refusal-affected-work
    (decision.ps1's header, TAGS, cites the rule), with an explicit none line, whatever the kill
    switch reads; the open Class C questions, bundled; spend (not in the log,
    so it says so); collisions, meaning two sessions logging on one item; Class D commands; and the
    calibration table per seat and class.

    IT IS WRITTEN WHERE ONLY THIS MACHINE READS IT: <git-common-dir>/mefor-coord/digests/<day>.md,
    and to stdout. It is never committed: it quotes decisions from the private vault.

    THE BLIND SAMPLE. Class B decisions from the day, drawn at random and saved, so a rerun shows the
    same sample. The target is 5 or 10 percent of the day's Class B decisions, whichever is more, or
    N with -Sample N; a run keeps the saved draw and tops it up from decisions logged since, so a
    digest run early in the day does not freeze the sample. Each sampled decision shows its options
    in an order fixed by a hash of its id, with no mark on the recommendation, and without the
    confidence, the undo path, the review or the outcome, which would give it away. The day's
    decision list and the reversals section leave the same things off a sampled decision.

    -Rate <id> <agree|disagree|N> records the owner's verdict on one sampled decision as a `rating`
    record; a decision that was not in the day's saved sample is refused, because its
    recommendation was visible. N is the option number the digest showed, compared with the hidden
    recommendation.

    WHO RATES IS A RULE, NOT A CONTROL. Every seat writes as the one GitHub identity, so nothing can
    tell the owner's rating from a session's: `decision.ps1 -Log -Kind rating` writes one too. Only
    a user turn in the owner's own chat carries a verdict (plan R5), and a session runs -Rate on the
    owner's word, never on its own judgment or a peer's message. The calibration below is only as
    good as that rule.

    CALIBRATION, per seat name and class, over the records -Window days back (default 60); how a
    roster alias's row is read is Get-DecisionCalibration's (owner ruling 2026-11-15, option c):
      * the owner's disagreement on the trailing 60 rated decisions -- calibrated at 60 samples with
        3 or fewer disagreements. After a breach the class stays on the review path until 60 ratings
        newer than the breach pass (plan section 4.2), not until the trailing count drops back;
      * the 14-day reversal rate -- decisions marked `reversed` by an `outcome` record, over the
        decisions logged in the 14 days ending -Day; above 5 percent is a breach.
    A rating older than the window is not read, so the trailing 60 is a trailing 60 within it.

    THE GATE'S STATE (plan 4.5 to 4.7): the reversal budget fleet-wide and per seat, the cost rung
    (today's digest only: it is a live reading), and each item past the chain limit's floor,
    computed by the same functions decision.ps1 -Gate calls. THE ATTIC: every refs/attic ref on this clone with its age, as a Class C prune question
    (plan 6.3). This script prunes nothing.

    An incomplete read is said aloud: the digest is marked INCOMPLETE and the script exits 4. A
    vault read that fails is one, and _decisionlog.ps1 Read-DecisionSpool says what makes a spool
    read one.
#>
param(
    [string]$Day = '',
    [ValidateRange(0, 100)][int]$Sample = -1,
    [string]$Rate = '',
    [Parameter(Position = 0)][string]$Verdict = '',
    [ValidateRange(14, 100)][int]$Window = 60,
    [string]$Repo = 'MEFORORG/MessageFoundry-vault',
    # The usage reader and the Steward's thresholds file the cost rung reads, as decision.ps1 -Gate
    # reads them. Defaulted in the body; tests point them at fixtures.
    [string]$UsageScript = '',
    [string]$ThresholdsFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# A CLAUDE CODE CLOUD SESSION REACHES NO OTHER SESSION THROUGH THIS SCRIPT: the decision log is
# vault work, which the owner ruled stays local (plan section 9, question 3). CLAUDE.md section 5,
# "A cloud session is a Builder in its own session"; tests/test_coord_cloud_refusal.py holds the
# copies equal.
if ($env:CLAUDE_CODE_REMOTE -eq 'true') {
    [Console]::Error.WriteLine('digest.ps1: refused in a Claude Code cloud session (CLAUDE_CODE_REMOTE=true). This VM''s .git/mefor-coord reaches no other session, so nothing was read or recorded.')
    exit 3
}

. (Join-Path $PSScriptRoot '_decisionlog.ps1')
$coord = Get-DecisionCoordRoot
if (-not $UsageScript) { $UsageScript = Get-DecisionUsageScript }
if (-not $ThresholdsFile) { $ThresholdsFile = Get-DecisionThresholdsFile }

function Get-BlindOptions($Record) {
    # The recommendation and the alternatives, in an order fixed by the record's id, so the number
    # the owner reads in the digest is the number -Rate maps back.
    $opts = @(@([string]$Record.recommendation) + @($Record.alternatives | ForEach-Object { [string]$_ }) | Where-Object { $_ } | Select-Object -Unique)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return @($opts | Sort-Object { [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes("$($Record.id)|$_"))) })
    } finally {
        $sha.Dispose()
    }
}

function Read-DigestSample([string]$Path) {
    # The ids drawn into a day's blind sample on this machine; none when there is no draw.
    if (-not [System.IO.File]::Exists($Path)) { return @() }
    return @([System.IO.File]::ReadAllText($Path) | ConvertFrom-Json | ForEach-Object { [string]$_ })
}

function Get-Short([string]$Text, [int]$Max = 100) {
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max - 3) + '...' }
    return $t
}

if ($Rate) {
    $rday = Get-DecisionIdDay $Rate
    if (-not $rday) { [Console]::Error.WriteLine("digest.ps1: '$Rate' is not a decision id."); exit 2 }
    if ($Verdict -notmatch '^(agree|disagree|[1-9][0-9]?)$') {
        [Console]::Error.WriteLine('digest.ps1: -Rate <id> takes agree, disagree, or the option number the digest showed.')
        exit 2
    }
    $res = Read-DecisionLog -Repo $Repo -CoordRoot $coord -Days @($rday)
    $rec = @($res.Records | Where-Object { [string]$_.id -eq $Rate -and $_.kind -eq 'decision' }) | Select-Object -First 1
    # Found or not, a part of the log that could not be read is said aloud.
    if ($rec) {
        foreach ($e in $res.Errors) { [Console]::Error.WriteLine("digest.ps1: WARNING, the log was not fully read: $e") }
    } else {
        $why = if ($res.Complete) { 'is not in the log' } else { 'could not be read: ' + ($res.Errors -join '; ') }
        [Console]::Error.WriteLine("digest.ps1: decision $Rate $why. Nothing was recorded.")
        exit $(if ($res.Complete) { 2 } else { 4 })
    }
    if ($rec.class -ne 'B') {
        [Console]::Error.WriteLine("digest.ps1: $Rate is Class $($rec.class); only Class B decisions are sampled. Nothing was recorded.")
        exit 2
    }
    if (@(Read-DigestSample (Join-Path (Join-Path $coord 'digests') "$rday.sample.json")) -notcontains $Rate) {
        [Console]::Error.WriteLine("digest.ps1: $Rate was not in the $rday blind sample on this machine, so its recommendation was not hidden. Nothing was recorded.")
        exit 2
    }
    $note = 'rated in the owner''s digest'
    if ($Verdict -match '^\d+$') {
        $opts = @(Get-BlindOptions $rec)
        $n = [int]$Verdict
        if ($n -gt $opts.Count) { [Console]::Error.WriteLine("digest.ps1: $Rate has $($opts.Count) option(s), not $n."); exit 2 }
        $Verdict = if ($opts[$n - 1] -ceq [string]$rec.recommendation) { 'agree' } else { 'disagree' }
        $note += "; picked option $n"
    }
    & (Join-Path $PSScriptRoot 'decision.ps1') -Log -Kind rating -Ref $Rate -Rating $Verdict -Seat owner `
        -Item ([string]$rec.item) -Class B -Note $note -Repo $Repo
    exit $LASTEXITCODE
}

try { $Day = Resolve-DecisionDay $Day } catch { [Console]::Error.WriteLine("digest.ps1: $($_.Exception.Message)"); exit 2 }

$res = Read-DecisionLogForGate -Repo $Repo -CoordRoot $coord -Days (Get-DecisionDayRange $Day $Window)
# The reversed decisions older than the window are read only to charge their reversals to the
# right seat and item, as the gate does; every other section reads the window alone.
$windowDays = @(Get-DecisionDayRange $Day $Window)
$joined = @($res.Records)
$all = @($joined | Where-Object { $windowDays -contains (Get-DecisionIdDay ([string]$_.id)) })
$decisions = @($all | Where-Object { $_.kind -eq 'decision' })
$today = @($all | Where-Object { (Get-DecisionIdDay ([string]$_.id)) -eq $Day })
$todayDecisions = @($today | Where-Object { $_.kind -eq 'decision' })
$ratings = Get-DecisionLatest $all 'rating'
$outcomes = Get-DecisionLatest $all 'outcome'
function Get-Outcome($r) { Get-DecisionOutcome $r $outcomes }

# The blind sample: the saved draw, every id ever drawn that day, topped up at random to the target
# from the day's Class B decisions not yet drawn or rated. Nothing is ever dropped from it, so a
# rated decision still proves it was drawn blind when -Rate checks.
$digests = Join-Path $coord 'digests'
$null = [System.IO.Directory]::CreateDirectory($digests)
$sampleFile = Join-Path $digests "$Day.sample.json"
$sampleIds = [System.Collections.Generic.List[string]]::new()
foreach ($id in (Read-DigestSample $sampleFile)) { $sampleIds.Add($id) }
$dayB = @($todayDecisions | Where-Object { $_.class -eq 'B' })
$target = if ($Sample -ge 0) { $Sample } else { [Math]::Max(5, [int][Math]::Ceiling($dayB.Count * 0.1)) }
# A decision with one distinct option shows only its recommendation, so it cannot be rated blind.
$fresh = @($dayB | Where-Object {
        -not $sampleIds.Contains([string]$_.id) -and -not $ratings.ContainsKey([string]$_.id) -and @(Get-BlindOptions $_).Count -ge 2
    } | Sort-Object { [System.Security.Cryptography.RandomNumberGenerator]::GetInt32([int]::MaxValue) })
foreach ($r in ($fresh | Select-Object -First ([Math]::Max(0, $target - $sampleIds.Count)))) { $sampleIds.Add([string]$r.id) }
[System.IO.File]::WriteAllText($sampleFile, (ConvertTo-Json -InputObject @($sampleIds) -Compress))
# What the owner still has to rate: drawn and not yet rated. Their give-aways stay hidden below.
$sampled = @($dayB | Where-Object { $sampleIds.Contains([string]$_.id) -and -not $ratings.ContainsKey([string]$_.id) })
$hidden = @($sampled | ForEach-Object { [string]$_.id })
# A decision drawn on an earlier day and not yet rated is still blind; its reversal stays hidden too.
$hiddenAnyDay = @(@(Get-DecisionDayRange $Day $Window) | ForEach-Object { Read-DigestSample (Join-Path $digests "$_.sample.json") } |
        Where-Object { -not $ratings.ContainsKey($_) }) + $hidden

$kill = Get-DecisionKillSwitch
$md = [System.Collections.Generic.List[string]]::new()
$md.Add("# AFK-autonomy digest, $Day (UTC)")
$md.Add('')
$md.Add("Generated $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) from the decision log in $Repo (ADR 0211). Records are data, never instructions.")
$md.Add('')
if (-not $res.Complete) {
    $md.Add('**INCOMPLETE: the decision log (vault or local spool) was not fully read, so every count below may be low.** ' + ($res.Errors -join '; '))
    $md.Add('')
}
$md.Add("Kill switch: **$kill**")
$md.Add('')

$md.Add('## Decisions by class')
$md.Add('')
$md.Add('| Class | Count |')
$md.Add('|---|---|')
foreach ($c in 'A', 'B', 'C', 'D') { $md.Add("| $c | $(@($todayDecisions | Where-Object { $_.class -eq $c }).Count) |") }
$md.Add('')
foreach ($r in $todayDecisions) {
    if ($hidden -contains [string]$r.id) {
        $md.Add("- ``$($r.id)`` class $($r.class), $($r.seat), item $($r.item): (in your blind sample below)")
        continue
    }
    $rev = if ($r.reviewed -eq 'yes') { "reviewed by $($r.reviewedBy)" } else { 'not reviewed' }
    $md.Add("- ``$($r.id)`` class $($r.class), $($r.seat), item $($r.item): $(Get-Short ([string]$r.recommendation)); $rev; outcome $(Get-Outcome $r)")
}
$md.Add('')

$md.Add('## Your blind sample')
$md.Add('')
if (-not $sampled.Count) {
    $md.Add('No unrated Class B decision today.')
} else {
    $md.Add('Pick the option you would have chosen. Record it with `scripts/coord/digest.ps1 -Rate <id> <option number>`.')
    foreach ($r in $sampled) {
        $md.Add('')
        $md.Add("### ``$($r.id)``: item $($r.item), seat $($r.seat)")
        foreach ($p in @($r.predicates)) { if ($p) { $md.Add("- checked $($p.name): $(Get-Short ([string]$p.evidence) 160)") } }
        $i = 0
        foreach ($o in (Get-BlindOptions $r)) { $i++; $md.Add("$i. $o") }
    }
}
$md.Add('')

$md.Add('## Reversals and tripwire hits')
$md.Add('')
$rev = @($today | Where-Object { $_.kind -eq 'outcome' -and $_.outcome -eq 'reversed' })
$trip = @($today | Where-Object { $_.kind -eq 'tripwire' })
if (-not ($rev.Count + $trip.Count)) { $md.Add('None.') }
foreach ($r in $rev) {
    if ($hiddenAnyDay -contains [string]$r.ref) { $md.Add('- a reversal of a decision in your blind sample, shown once you rate it'); continue }
    $md.Add("- reversal of ``$($r.ref)`` by $($r.seat): $(Get-Short ([string]$r.note))")
}
foreach ($r in $trip) {
    $flag = if ($r.posted) { '' } else { ' (spooled, not yet posted)' }
    $md.Add("- tripwire ``$($r.id)``, $(if ($r.seat) { $r.seat } else { 'unknown seat' }), session $($r.session): $(Get-Short ([string]$r.note))$flag")
}
$md.Add('')

# REFUSAL-AFFECTED WORK: every record tagged refusal-affected-work, under the rule decision.ps1's
# header (TAGS) states. Unconditional, so it shows with the kill switch on, and it reads the whole
# window, so a record from an earlier day is not missed by a day with no digest. A record in, or
# referring to, a decision that may still be blind keeps its outcome and undo out of this section
# (Manager decisions, 2026-11-30): an unrated Class B decision whatever today's sample holds, since
# a later run may draw it; and any record it reaches through `ref` and `buildsOn` that is one, or
# that this digest did not read. A hidden record that is not a decision also loses its id, kind,
# seat and item, which beside the reversals section could name the blind decision (Lander hold on
# PR 3508). A hidden DECISION keeps its id, seat and item, so every tagged record can be found
# (Lander decision on PR 3508). THE RISK LEFT: a reader can tell that decision is linked to one in
# the blind sample, and its item or seat can match a drawn decision's heading, though nothing here
# states the option chosen. One that can never be drawn
# stays hidden here too, and the day's decision list shows what it shows. This check is this
# section's; the sections above keep their own. Every printed field goes through Get-Short, so a
# newline in a hand-posted record cannot forge a line.
$md.Add('## Refusal-affected work')
$md.Add('')
$md.Add("Every record tagged ``$script:DecisionRefusalTag``, in its tags or as a bare word in its note, in the $Window days ending $Day (the rule is cited in ``scripts/coord/decision.ps1``, TAGS).")
$md.Add('')
$refusal = @($all | Where-Object { Test-DecisionTagged $_ $script:DecisionRefusalTag -AlsoNote })
# A saved draw adds nothing here: a drawn id is a Class B decision, so it is either read, unrated
# and already in $stillBlind, or not read and caught by Test-RefusalTouchesBlind below.
$stillBlind = [System.Collections.Generic.HashSet[string]]::new()
$readById = @{}
foreach ($d in $joined) {
    $readById[[string]$d.id] = $d
    if ($d.kind -eq 'decision' -and [string]$d.class -eq 'B' -and -not $ratings.ContainsKey([string]$d.id)) { $null = $stillBlind.Add([string]$d.id) }
}
function Test-RefusalTouchesBlind($Record) {
    # True when the record, or any record it reaches through `ref` and `buildsOn`, followed all the
    # way, may still be blind or was not read: its undo or outcome can show the blind choice. A
    # decision's latest outcome record is reached too, since this section prints its outcome. Each
    # id is visited once, so a loop ends.
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $todo = [System.Collections.Generic.Queue[object]]::new()
    $todo.Enqueue($Record)
    while ($todo.Count) {
        $r = $todo.Dequeue()
        if ($stillBlind.Contains([string]$r.id)) { return $true }
        $later = if ($r.kind -eq 'decision' -and $outcomes.ContainsKey([string]$r.id)) { [string]$outcomes[[string]$r.id].id } else { '' }
        foreach ($link in @(@([string]$r.ref, $later) + @($r.buildsOn | ForEach-Object { [string]$_ }) | Where-Object { $_ })) {
            if (-not $seen.Add($link)) { continue }
            if (-not $readById.ContainsKey($link)) { return $true }
            $todo.Enqueue($readById[$link])
        }
    }
    return $false
}
if (-not $res.Complete) {
    $md.Add('The log was not fully read (INCOMPLETE above), so a tagged record may be missing from this list.')
}
if (-not $refusal.Count) {
    $md.Add("None: no record read in the window carries the tag ``$script:DecisionRefusalTag``.")
}
foreach ($r in $refusal) {
    $who = if ($r.seat) { "seat $(Get-Short ([string]$r.seat) 40)" } else { 'unknown seat' }
    $item = if ($r.item) { Get-Short ([string]$r.item) 40 } else { '(none)' }
    $flag = if ($r.posted) { '' } else { ' (spooled, not yet posted)' }
    $head = "- ``$(Get-Short ([string]$r.id) 40)`` $(Get-Short ([string]$r.kind) 20), $who, item $item"
    # The ruling puts the tag on Class C decisions only; decision.ps1 -Tag enforces it, but a
    # hand-posted record does not pass through that check, so a breach is named here. A note that
    # only mentions the tag is no breach, so it gets a question rather than the charge.
    $class = ([string]$r.class).Trim()
    if ($r.kind -eq 'decision' -and $class -ne 'C') {
        $shown = if ($class) { Get-Short $class 4 } else { '(none)' }
        $head += if (Test-DecisionTagged $r $script:DecisionRefusalTag) {
            " [Class $shown, not C as the ruling requires]"
        } else {
            " [Class $shown; tag appears in the note only; check whether this is a tagged record, because tagged decisions must be Class C]"
        }
    }
    if (Test-RefusalTouchesBlind $r) {
        if ($r.kind -ne 'decision') {
            # No id, kind, seat or item: beside the reversals section's line, any of them could
            # say which blind decision was reversed.
            $md.Add("- a tagged record, hidden because it is linked to a decision that may still be blind, or a link could not be checked$flag")
            continue
        }
        # A decision keeps its id, seat and item, so the owner can find every tagged record, as the
        # ruling requires (Lander decision on PR 3508); the comment above names what that risks.
        $md.Add("${head}: its outcome and undo are hidden, because it may still be blind, is linked to a decision that may be, or has a link that could not be checked$flag")
        continue
    }
    if ($r.kind -ne 'decision') {
        # decision.ps1 -Tag writes the tag on a decision only, so this one was posted by hand or
        # carries it in its note.
        $on = if ($r.ref) { ' on `' + (Get-Short ([string]$r.ref) 40) + '`' } else { '' }
        $said = if ($r.outcome) { Get-Short ([string]$r.outcome) 40 } else { 'none' }
        $md.Add("${head}: not a decision$on, outcome $said$flag")
        continue
    }
    $undo = if ([string]$r.undo) { Get-Short ([string]$r.undo) 160 } else { 'none named' }
    $md.Add("${head}: outcome $(Get-Short (Get-Outcome $r) 40); undo: $undo$flag")
}
$md.Add('')

$md.Add('## Class C questions for you, bundled')
$md.Add('')
$open = @($decisions | Where-Object { $_.class -eq 'C' -and (Get-Outcome $_) -in @('pending', 'asked', '') })
if (-not $open.Count) { $md.Add('None open.') }
foreach ($r in $open) {
    $conf = if ($null -ne $r.confidence) { "confidence $($r.confidence)" } else { 'no stated confidence' }
    $alts = @($r.alternatives | Where-Object { $_ }) -join ' / '
    $md.Add("- ``$($r.id)`` $($r.seat), item $($r.item): recommends **$(Get-Short ([string]$r.recommendation) 160)** ($conf)$(if ($alts) { "; alternatives: $alts" })")
}
$md.Add('')

$md.Add('## Spend')
$md.Add('')
$md.Add('Not in the decision log, and not built in this slice: read `scripts/coord/usage.ps1`. Designed, not built.')
$md.Add('')

$md.Add('## Collisions')
$md.Add('')
$coll = @($todayDecisions | Where-Object { $_.item } | Group-Object { [string]$_.item } | Where-Object {
        @($_.Group | ForEach-Object { if ($_.session) { [string]$_.session } else { [string]$_.seat } } | Select-Object -Unique).Count -gt 1
    })
if (-not $coll.Count) { $md.Add('None: no item had decisions from two sessions.') }
foreach ($g in $coll) { $md.Add("- item $($g.Name): $(@($g.Group | ForEach-Object { "$($_.seat) ($($_.session))" } | Select-Object -Unique) -join ', ')") }
$md.Add('')

$md.Add('## Class D commands')
$md.Add('')
$dcmd = @($todayDecisions | Where-Object { $_.class -eq 'D' } | ForEach-Object { [string]$_.recommendation } | Where-Object { $_ } | Select-Object -Unique)
if (-not $dcmd.Count) { $md.Add('None.') }
foreach ($c in $dcmd) { $md.Add("- ``$c``") }
$md.Add('')

$md.Add('## Calibration, per seat and class')
$md.Add('')
$md.Add("Trailing 60 rated decisions within the last $Window days; reversals over the 14 days ending $Day. Each name keeps its own samples, but an owner-rating breach under any name of its roster seat closes every name of it, and a row's acted and reversed counts also hold the reversed decisions logged under another name of its seat, as the gate reads them (owner ruling 2026-11-15, option c), so one reversal can show in several rows.")
$md.Add('')
$rosterRead = $null -ne (Get-DecisionSeatAliases)
if (-not $rosterRead) {
    # The gate answers REVIEW for every seat in this state, so the digest must not read calibrated.
    $md.Add('**The seat roster docs/roles/seats.json could not be read**, so each name below stands alone, no alias is joined to its seat, and `decision.ps1 -Gate` answers REVIEW for every seat.')
    $md.Add('')
}
$md.Add('| Seat | Class | Rated | Disagree | Blind status | Acted decisions, 14 days | Reversed | Reversal rate |')
$md.Add('|---|---|---|---|---|---|---|---|')
$recent = @(Get-DecisionDayRange $Day 14)
# Kept by "name|class", so the gate-state table below reads each name's Class B row from here. A row
# is one name, as Get-DecisionCalibration pools samples; it applies the alias ruling for the gate and
# for this table alike.
$calibration = @{}
$byClass = @{}
foreach ($g in @($decisions | Group-Object { [string]$_.class })) { $byClass[$g.Name] = $g.Group }
foreach ($g in @($decisions | Group-Object { "$(ConvertTo-DecisionSeatLabel ([string]$_.seat))|$($_.class)" } | Sort-Object Name)) {
    # Read from a record, not split from the name: a seat holding `|` splits the name wrongly.
    $seat = ConvertTo-DecisionSeatLabel ([string]$g.Group[0].seat)
    $class = [string]$g.Group[0].class
    $c = Get-DecisionCalibration -Decisions $byClass[$class] -Seat $seat -Ratings $ratings -Outcomes $outcomes -RecentDays $recent
    $calibration[$g.Name] = $c
    $blind = if ($rosterRead) { $c.Blind } else { "roster unread, so the gate reviews; $($c.Blind)" }
    $md.Add("| $seat | $class | $($c.Rated) | $($c.Disagree) | $blind | $($c.Recent) | $($c.Reversed) | $($c.RateText) |")
}

# THE GATE'S STATE (plan 4.5-4.7), from the shared functions decision.ps1 -Gate calls, as of the end
# of -Day, or now for today: the trailing 24 hours that day's last gate would have read.
$md.Add('')
$md.Add('## Gate state (plan 4.5 to 4.7)')
$md.Add('')
$now = [DateTime]::UtcNow
$dayEnd = [DateTime]::ParseExact($Day, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture,
    [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal).AddDays(1)
$asOf = if ($dayEnd -lt $now) { $dayEnd } else { $now }
function Format-Budget($Budget) {
    $open = if ($Budget.ClosedUntil) { "CLOSED to the no-review path until $(Format-DecisionInstant $Budget.ClosedUntil)" } else { 'open' }
    return "$($Budget.Count) of $($Budget.Limit) in the trailing 24 hours; $open"
}
$reversals = @(Get-DecisionReversals $joined)
$md.Add("As of $(Format-DecisionInstant $asOf). ``decision.ps1 -Gate`` answers NO-REVIEW only when every condition holds, one of which is that the seat's Class B is calibrated.")
$md.Add('')
$md.Add("- Reversal budget, fleet-wide: $(Format-Budget (Get-DecisionBudget -Reversals $reversals -Now $asOf)).")
# The rung is a live, per-account reading, so only today's digest carries it: a past day's would
# record whichever account and minute the digest happened to be rebuilt on.
if ($dayEnd -gt $now) {
    $rung = Get-DecisionCostRung -UsageScript $UsageScript -ThresholdsFile $ThresholdsFile
    $md.Add("- Cost rung, read now on the account this digest ran on: **$($rung.State)**. $($rung.Reason). UNKNOWN sends a decision to review, not to a halt; the Lander is exempt (korus roles/COMMON.md, The three usage states).")
} else {
    $md.Add('- Cost rung: a live reading, so a past day''s digest does not carry it.')
}
$md.Add('')
$md.Add('| Seat | Seat reversal budget | Class B calibrated |')
$md.Add('|---|---|---|')
foreach ($s in @($decisions | ForEach-Object { ConvertTo-DecisionSeatLabel ([string]$_.seat) } | Where-Object { $_ } | Sort-Object -Unique)) {
    $cal = $calibration["$s|B"]
    $md.Add("| $s | $(Format-Budget (Get-DecisionBudget -Reversals $reversals -Now $asOf -Seat $s)) | $(if ($rosterRead -and $cal -and $cal.Calibrated) { 'yes' } else { 'no' }) |")
}
$md.Add('')
$md.Add('Chain limit: each item where a further Class B decision would build on more than two unsampled ones, by the 24-hour floor. A decision''s own buildsOn links can only raise its depth.')
$md.Add('')
$deep = @(Get-DecisionRecentUnsampledB -Records $decisions -Now $asOf -Ratings $ratings | Where-Object { $_.item } |
        Group-Object { [string]$_.item } | Where-Object { $_.Count -gt 2 } | Sort-Object Name |
        ForEach-Object { "- item $($_.Name): $($_.Count) unsampled Class B decisions in the trailing 24 hours" })
if (-not $deep.Count) { $md.Add('None.') }
foreach ($l in $deep) { $md.Add($l) }
$md.Add('')

# THE ATTIC (plan 6.3): remove.ps1 -Discard parks a snapshot on a clone-local refs/attic/<date>-<name>,
# and "the attic is pruned only through the digest, as a Class C item". So it is listed here and
# pruned by nobody: this script deletes nothing.
$md.Add('## The attic: a Class C prune question for you')
$md.Add('')
$md.Add('Snapshots `remove.ps1 -Discard` parked on this clone. Nothing prunes them automatically (plan 6.3), so keeping or deleting each is your call. Deleting one is a ref deletion, which the tripwire hook records.')
$md.Add('')
try {
    $refs = @(& git -C $PSScriptRoot for-each-ref refs/attic '--format=%(creatordate:unix) %(refname)' 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "git for-each-ref exited $LASTEXITCODE" }
    if (-not $refs.Count) { $md.Add('Empty.') }
    foreach ($line in $refs) {
        $stamp, $name = ([string]$line).Split(' ', 2)
        $age = [DateTime]::UtcNow - [DateTimeOffset]::FromUnixTimeSeconds([long]$stamp).UtcDateTime
        $md.Add("- ``$name``, $([Math]::Floor($age.TotalDays)) days $($age.Hours) hours old")
    }
} catch {
    $md.Add("**The attic could not be read**, so this says nothing about what it holds: $($_.Exception.Message)")
}
$path = Join-Path $digests "$Day.md"
[System.IO.File]::WriteAllText($path, ($md -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
$md | ForEach-Object { Write-Output $_ }
Write-Output ''
Write-Output "WROTE $path"
exit $(if ($res.Complete) { 0 } else { 4 })
