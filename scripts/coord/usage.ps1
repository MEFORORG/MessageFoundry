# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    What the account's plan limits are doing, and whether a session is about to be cut off.

.DESCRIPTION
    Reads what `usage-collect.ps1` publishes from the Claude Code statusLine (see that file for why the
    statusLine is the only source). Adds the two things a raw reading cannot give you: a BURN RATE, and
    the only question that actually matters operationally -- WILL THIS WINDOW RUN OUT BEFORE IT RESETS?

    A percentage on its own does not answer that. 80% with a day left and nothing running is fine; 45%
    with three hours left and six sessions compiling is not.

    ONE WINDOW: `seven_day`, so the verdict below is the weekly window's. usage-collect.ps1's header
    says why.

    WHICH ACCOUNT'S NUMBERS. This root's. The publish path is per config root -- see usage-collect.ps1
    for why, stated once there -- so a bare invocation answers for the account THIS session booted
    against, not for the box. Use -AllRoots to see every root side by side.

    FOUR HONESTY RULES, because a usage tool that is confidently wrong is worse than no usage tool --
    it converts "I should check" into "I already know".

      1. NO PERCENTAGE WITHOUT ITS AGE. Every number is printed with how long ago it was last confirmed:
         it changed, or a session that had just called the API reported it. An idle session's repeat
         does not count; usage-collect.ps1 says why.
      2. DO NOT LET A STALE NUMBER CLEAR ANYTHING. Past -MaxAgeMinutes the window's state is UNKNOWN,
         not a last-known value dressed up as current. At least these still stop work on it:
           - a level_floor at the ceiling, which sets CRITICAL, as "at least this";
           - a level_floor at the gate's own level (HoldAt), which Get-DecisionCostRung reads for itself
             while this verdict stays UNKNOWN, because below the ceiling a floor is only a lower bound;
           - a rate from its history rows that projects a run-out, counted from now, before the reset or
             with no reset, which sets CRITICAL.
         Below two samples in the current window there is no rate and no projection, and the percentage
         bands still grade the reading. History that cannot give a trustworthy rate REFUSES the rate --
         at least rows spanning under the minimum that climbed one tick or less, rows across a reset
         the reading cannot name, too few rows once those dated well after now are set aside, and a
         history that could not be read. A fresh reading then reads UNKNOWN below the ceiling, and
         Get-Rate says why, unless the rate it falls back on projects a run-out before the reset, which
         stays CRITICAL. That fallback is the pre-guard rate (the last 400 history lines, no root
         filter, raw ages, no minimum span) or, where that rate does not rise and this root's guarded
         one does, the guarded rate. Get-Rate's comments say how the pre-guard rate is kept as a floor.
         This is STRICTER than the pre-guard code in at least two places, both failing closed: a
         guarded fallback can grade CRITICAL, and the gate halt, where that code had no rate; and a
         refused rate reads UNKNOWN, which the gate answers REVIEW, where that code could grade OK.
      3. NAME WHAT IS NOT MEASURED -- AND DO NOT OVERSTATE IT EITHER. The model-scoped weekly bucket
         (the "Weekly / Fable" bar) and the plan tier are not in the statusLine payload. Opus and
         Sonnet are NOT gaps: they have no separate bucket and draw on "All models", which is the
         `seven_day` window read here, so Opus work is fully covered. An earlier draft warned about an
         invisible Opus bucket that does not exist -- a false blind spot is its own failure, because a
         session told its headroom is unknowable stops trusting a reading that was accurate.
      4. REFUSE A READING FROM SOMEBODY ELSE'S ACCOUNT, AND SAY WHEN THAT CANNOT BE CHECKED. A document
         stamped with a config root other than the one it sits under is reported UNKNOWN, never as this
         session's headroom. A document carrying no stamp is read, and labelled UNVERIFIED -- absence
         of provenance and wrong provenance are different facts, and only one of them is an error.
      5. AN ACCOUNT WITH NO SUBSCRIPTION HAS NO HEADROOM, AND THAT IS A MEASUREMENT, NOT A GAP. A
         cancelled account is the one condition none of the four rules above could catch, and it fails
         in the worst direction: it stops burning quota, so its numbers freeze low and its publish
         directory goes quiet -- exactly what an IDLE account with a full pool looks like. Read
         through the marker (config-roots.ps1, Get-RootUnavailability), such a root reports
         UNAVAILABLE and NEVER a percentage.

    EXIT CODES, so a coordinator can branch without parsing prose:
        0  OK
        10 WARN        -- high, or projected to exhaust before reset with slack, on a fresh reading only
        11 CRITICAL    -- projected to exhaust before reset, or already at the ceiling, fresh or as a
                          stale level_floor. A stale reading, or one dated after now, reaches this too: at
                          the ceiling, projected to exhaust before reset, or projected at all with no reset
                          time
        20 UNKNOWN     -- no data, stale data with no level_floor at the ceiling, a window whose reset has
                          passed, a reading dated after now with none of the above, history rows no
                          trustworthy rate can be taken from (Get-Rate), or a reading this root
                          may not trust. A level_floor below the ceiling reads UNKNOWN too, because the
                          number is only a lower bound; the gate reads level_floor for itself
        21 UNAVAILABLE -- this account has no subscription; there is no pool to be a percentage of
    Every diagnostic state added for the per-root publish path is UNKNOWN/20: they distinguish WHICH
    FIX to apply, not how bad the situation is, and a coordinator branches on the codes above.

    21 IS DELIBERATELY NOT 20, and the distinction is the whole point of adding it. UNKNOWN means no
    measurement was obtained and the advice attached to it is "treat headroom as unknown, not as fine".
    UNAVAILABLE means a measurement WAS obtained and it is zero-spendable-forever. Folding the second
    into the first would understate a known fact, and would leave a coordinator waiting for a reading
    that is never coming. It is also not CRITICAL/11: CRITICAL says commit now because you are about to
    be cut off mid-task, which is a live pool running out, not an account that has none.

    "UNAVAILABLE" MEANS SOMETHING ELSE IN THE SIBLING INSTRUMENT, AND HARMONISING THE TWO NAMES BREAKS
    WHICHEVER SIDE MOVES. Here it means "this account has no subscription". In the separate reader at
    `%USERPROFILE%\.claude\mefor-usage\usage-now.py`, which asks the live API rather than reading
    anything this chain publishes, `unavailable` means "there is no credential to read", and the
    no-subscription case is a distinct state there named `cancelled` that prints NO ACTIVE
    SUBSCRIPTION. One word, two meanings, on one box. The two tools are INDEPENDENT -- neither reads
    the other, and usage-collect.ps1, this script and usage-headroom-inject.ps1 carry zero references
    to that file (measured 2026-09-13) -- so the collision costs nothing today. That independence is
    also why nobody notices it: the two vocabularies never meet in one place, so they read as
    agreement right up until somebody tidies them. Renaming this side's UNAVAILABLE to match that
    file's `unavailable` would collide with the exit-code contract above, which callers branch on at
    20 and 21. Renaming that file's `cancelled` to UNAVAILABLE would merge its no-credential state
    into its no-subscription state, and the merged state would advise `claude login` for a cancelled
    plan -- the one action a cancelled plan must not be told to take. Leave both names alone. That
    file carries the matching note beside its own state definitions.

.EXAMPLE
    pwsh -NoProfile -File scripts\coord\usage.ps1
    pwsh -NoProfile -File scripts\coord\usage.ps1 -Json
    pwsh -NoProfile -File scripts\coord\usage.ps1 -AllRoots
    # Peek at another root without leaving this session:
    pwsh -NoProfile -File scripts\coord\usage.ps1 -StateDir "$HOME\.claude-account-1\mefor-usage"
#>
[CmdletBinding()]
param(
    # NO DEFAULT. Resolved in the body from this session's own config root, because a param-block
    # default cannot call a function the script dot-sources (param() must be the first statement).
    # That constraint is a gift: computing it in the body is what lets reader, collector and installer
    # share ONE derivation instead of restating a literal that agrees by luck.
    [string]$StateDir,
    # Machine-readable, for the coordinator.
    [switch]$Json,
    # Older than this and a reading is stale: reported, and projected only to find a run-out (rule 2).
    [int]$MaxAgeMinutes = 20,
    # Rate is measured over at most this much recent history.
    [int]$RateWindowMinutes = 90,
    # One line per config root on this box. A SURVEY, NEVER A MERGE: these are different accounts with
    # different 7d pools, so summing, averaging or taking a worst-of across them would rebuild
    # the exact lie the per-root publish path removes.
    [switch]$AllRoots,
    # A parameter for the test-safety reason config-roots.ps1 states.
    [string]$HomeDir = $(if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') })
)

$script:GaveStateDir = $PSBoundParameters.ContainsKey('StateDir')

$ErrorActionPreference = "SilentlyContinue"

# THE READER NEEDS THIS GUARD MORE THAN THE COLLECTOR DOES, and SilentlyContinue is why. With the
# library missing, the dot-source failure is swallowed, Resolve-CurrentConfigRoot is not found
# (swallowed), $StateDir stays $null, Join-Path $null "latest.json" yields the EMPTY STRING, and this
# script would print "Nothing has published to ." and then diagnose `\settings.json` -- a confidently
# wrong answer, which is the one outcome the honesty rules above exist to prevent. The shipped param
# default could not fail this way; removing it introduces the hazard, so it is closed here.
$rootInfo = $null
$haveLib = $false
try {
    . (Join-Path $PSScriptRoot 'config-roots.ps1')
    $rootInfo = Resolve-CurrentConfigRoot -HomeDir $HomeDir
    $haveLib = $true
}
catch { }
# THE FLOOR IS THE LIBRARY, NOT THE PATH, and testing the path alone would leave a hole. An explicit
# -StateDir resolves the path without the library, but every downstream check -- Test-IsOurStatusLine,
# Get-WiredStateDir, Test-SameRoot -- comes from it, and under SilentlyContinue a missing function is
# swallowed rather than raised. That would produce a full, confidently wrong diagnosis. Refuse on the
# library, whatever the path.
if (-not $haveLib) {
    $reason = "cannot resolve this session's config root -- scripts\coord\config-roots.ps1 did not load"
    if ($Json) { @{ state = "UNKNOWN"; reason = $reason; path = $null } | ConvertTo-Json -Compress | Write-Output }
    else { Write-Host ""; Write-Host "UNKNOWN. $reason" -ForegroundColor Yellow; Write-Host "" }
    exit 20
}
if (-not $StateDir) { $StateDir = Get-UsageStateDir $rootInfo.Path }

# DEFINED BEFORE THE FIRST EARLY EXIT, because -AllRoots surveys every root on every route that
# reaches a reading, and the routes that refuse this session's own root exit before the reading. A
# survey that ran only when this root had a usable document was missing exactly when the operator
# most needs the other roots (BACKLOG #5955).
$readRoot = Split-Path $StateDir -Parent

# WHY THE READER DIAGNOSES AND THE INSTALLER CANNOT. The reader is the only half that runs INSIDE the
# pin, so it is the only one positioned to see which root a session really boots against. And because
# it already has to open this root's settings.json to answer at all, the wired command is in hand at
# no extra cost -- which is what lets it distinguish "not wired" from "wired to publish somewhere
# else", two states with completely different fixes that the old one-line message merged.
#
# AT LEAST TEN STATES; the function below is the list. CORRECTED 2026-09-30: this read "EIGHT STATES",
# already one short before WIRED_POWERSHELL_SOURCE joined for BACKLOG #1459. The old message
# named none of them. It said "not installed or has not run yet" and printed the bare installer
# command with no root. So following the reader's own advice re-ran the exact invocation that produced the false INSTALLED claim in the first place.
function Get-StatusLineDiagnosis([string]$Root, [string]$ReadingFrom) {
    $settingsPath = Join-Path $Root "settings.json"
    # THE DIRECTORY ITSELF FIRST. A typo'd CLAUDE_CONFIG_DIR otherwise reads as "this root has no
    # settings.json", and the remedy printed for that state is an installer invocation the installer
    # REFUSES (it will not create a config root). The operator follows the advice, gets a refusal, and
    # nothing anywhere has named the actual fault.
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return [ordered]@{
            settings_path   = $settingsPath
            state           = "NO_SUCH_ROOT"
            line            = "NO SUCH DIRECTORY -- the config root itself does not exist"
            remedy          = @("Nothing can be wired here, and the installer refuses to create a config root.",
                "Fix CLAUDE_CONFIG_DIR (or the launcher that sets it) to name a directory that exists.")
            wired_state_dir = $null
            wired_collector = $null
        }
    }
    $o = [ordered]@{
        settings_path = $settingsPath
        state         = "NOT_WIRED_NO_SETTINGS"
        line          = "NOT WIRED -- this root has no settings.json"
        remedy        = @("No session booting from this root can publish. Wire it (owner, plain terminal):",
            "  pwsh -NoProfile -File scripts\coord\install-usage-statusline.ps1 -ConfigDir `"$Root`"")
        wired_state_dir = $null
        wired_collector = $null
    }
    if (-not (Test-Path -LiteralPath $settingsPath)) { return $o }

    $settings = $null
    try { $settings = Get-Content -LiteralPath $settingsPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch {
        $o.state = "SETTINGS_UNREADABLE"
        $o.line = "UNKNOWN -- settings.json is not valid JSON"
        $o.remedy = @("An unparseable settings.json silently disables EVERY setting in it, not just this one.",
            "Fix that first.")
        return $o
    }

    $cmd = [string]$settings.statusLine.command
    if ([string]::IsNullOrWhiteSpace($cmd)) {
        $o.state = "NOT_WIRED_NO_STATUSLINE"
        $o.line = "NOT WIRED -- settings.json carries no statusLine"
        return $o
    }
    if (-not (Test-IsOurStatusLine $cmd)) {
        $o.state = "FOREIGN_STATUSLINE"
        $o.line = "FOREIGN -- a statusLine that is not ours owns this root's status bar"
        $o.remedy = @("The collector never runs here, and the installer REFUSES to replace someone else's",
            "statusLine. Merge the two commands by hand, or remove theirs, then re-install.")
        return $o
    }

    $o.wired_state_dir = Get-WiredStateDir $cmd
    $o.wired_collector = Get-WiredCollectorPath $cmd
    $reinstall = @("Re-wire this root so the two agree:",
        "  pwsh -NoProfile -File scripts\coord\install-usage-statusline.ps1 -ConfigDir `"$Root`"")

    if ($null -eq $o.wired_state_dir) {
        $o.state = "WIRED_LEGACY"
        $o.line = "WIRED (ours) but the command carries no -StateDir -- written before publish paths were per-root. Where it publishes depends on the collector's own fallback at run time."
        $o.remedy = $reinstall
        return $o
    }
    if ($o.wired_collector -and -not (Test-Path -LiteralPath $o.wired_collector)) {
        $o.state = "WIRED_COLLECTOR_MISSING"
        $o.line = "WIRED (ours) but the collector it names is absent: $($o.wired_collector)"
        $o.remedy = @("The status bar shows 'mefor-usage: collector missing' and nothing publishes.",
            "Advance the primary checkout, or re-install to point at a collector that exists.")
        return $o
    }
    if (-not (Test-SameRoot $o.wired_state_dir $ReadingFrom)) {
        # THIS ARM IS THE POINT OF THE WHOLE DIAGNOSIS. Without it the reader tells the operator to
        # restart and wait, forever, with nothing anywhere saying the two halves disagree -- which is
        # the original defect relocated rather than fixed.
        $o.state = "WIRED_ELSEWHERE"
        $o.line = "WIRED (ours) but it publishes to $($o.wired_state_dir), and this session reads $ReadingFrom. WAITING WILL NOT FIX THIS."
        $o.remedy = $reinstall
        return $o
    }
    # THE LAST ARM BEFORE WIRED_HERE, AND IT REPLACES ONLY THAT ONE. The arms above keep their
    # diagnosis: each already offers the installer run, which also replaces PowerShell source, and
    # WIRED_LEGACY / WIRED_ELSEWHERE name a path fact an operator still needs. What was wrong is this: a
    # PowerShell-source command whose `$d = '...'` path matched came back WIRED_HERE, told to "start a
    # NEW session" -- advice that cannot work, because bash cannot parse the command and pwsh never
    # starts (BACKLOG #1459; measured on a live account root 2026-09-30).
    #
    # NOT IN $dxUntrusted, ON PURPOSE. On a box where Claude Code runs the statusLine under bash no
    # fresh reading can exist, and an old one reads UNKNOWN. On a box where it runs under some other
    # shell the command may work, and a fresh reading it wrote is real. THE COST: an old reading that
    # is stamped, with its reset ahead, also sets level_floor here, so the gate can HALT on a number
    # that nothing on this root may be able to correct. ADR 0211 states it as a limit.
    if (Test-IsPowerShellSourceStatusLine $cmd) {
        $o.state = "WIRED_POWERSHELL_SOURCE"
        $o.line = "WIRED (ours) but the command is PowerShell source. Claude Code runs a statusLine under bash where Git Bash is installed, and bash cannot parse it, so pwsh never starts and nothing publishes. WAITING WILL NOT FIX THIS."
        $o.remedy = @("Re-wire this root (owner, plain terminal); the installer replaces it with a command both shells run:",
            $reinstall[1])
        return $o
    }
    $o.state = "WIRED_HERE"
    $o.line = "WIRED (ours), and it is wired to publish where this reader is looking"
    $o.remedy = @("Settings are read at session START, so a session already running when it was wired still",
        "has none. Start a NEW session pinned to this root and give it about ten seconds. Interactive",
        "only -- it never runs under 'claude -p' or the SDK, so a headless coordinator can read this",
        "and can never publish it.")
    return $o
}

function Get-AgeMinutes($v) {
    if (-not $v) { return $null }
    # THE DATE READING ITSELF LIVES IN ConvertTo-UtcDateTime (config-roots.ps1), which carries the
    # measurement behind it. This function is the SUBTRACTION and nothing else, because the marker
    # reader needs the same coercion and two copies of it is how one of them comes to disagree.
    #
    # What that rule is protecting, kept here because it is what makes the guard below load-bearing:
    # a stringified-then-reparsed timestamp loses its 'Z', is read as LOCAL, and dated a reading taken
    # 90 seconds earlier as 299 minutes in the FUTURE. The SIGN is what made it dangerous rather than
    # merely wrong -- a negative age passes an `age -gt max` staleness test unconditionally, so the
    # guard against a dead publisher would have been disarmed on every non-UTC machine while still
    # looking present.
    $t = ConvertTo-UtcDateTime $v
    if ($null -eq $t) { return $null }
    return [math]::Round(($nowUtc - $t).TotalMinutes, 1)
}

# DATED AFTER NOW, at any distance. This compares the instants, because an age is rounded and a stamp
# seconds ahead rounds to 0. There is no tolerance, because a real stamp needs none: the collector stamps
# before it writes, this script opens the document before it reads the clock, and both use this box's
# clock. So a reading dated ahead means the clock stepped back or the stamp is wrong. Get-WindowReport
# says what such a reading does.
function Test-DatedAfterNow($v) {
    $t = ConvertTo-UtcDateTime $v
    return [bool]($null -ne $t -and $t -gt $nowUtc)
}

# --- burn rate ------------------------------------------------------------------------------------
#
# ONLY WITHIN ONE WINDOW EPOCH. When a window resets, the percentage falls off a cliff (90 -> 0). A rate
# computed across that boundary is a large NEGATIVE number, which would read as "consumption has stopped"
# at the exact moment a fresh window starts being spent. Rows are therefore grouped by their reset epoch
# and only rows sharing the CURRENT epoch are used.
#
# THREE ANSWERS, NOT TWO (BACKLOG #5494). $null is NO RATE: no history, or fewer than two rows, which
# is a flat or slow burn, and the owner's rung then falls back to the level. A result with Refused set
# is a REFUSED RATE: no number from the rows can be trusted, so Get-WindowReport reads a fresh window
# UNKNOWN below the ceiling, unless its Fallback projects a run-out before the reset. The Fallback is the
# pre-guard rate (FallbackKind 'unguarded'), or the guarded rate itself where the pre-guard rate does not
# rise (FallbackKind 'guarded'); with neither, both are $null.
# Folding a refusal into no rate would be a calm answer, because the level reads a pool below the
# gate's rung as clear; and any small positive rate lifts that backstop, so a
# diluted number is the fail-open the refusals below exist to prevent. Otherwise, PctPerHour, with a
# Note when rows were set aside.
#
# A row dated this far ahead of now is not clock skew. Test-DatedAfterNow allows a reading no tolerance,
# because a reading ahead is only graded more cautiously; a row ahead changes a span. Within it, a row
# keeps its raw age, because a backward clock step dates every row before it ahead by the same amount
# and the span, a difference, is unchanged. Past it, the row's date would stretch the span by its
# distance and dilute the rate toward 0, so its date is set aside and reported. Its LEVEL is kept:
# usage does not fall inside a window, so the level it carries was reached, and dropping it understated
# a real burn.
$RateClockSkewMinutes = 5.0
# THE SHORTEST SPAN ONE TICK IS EXTRAPOLATED OVER. The weekly moves in whole percents, so one tick's
# true change is anywhere under two percent, and divided by seconds it reads as hundreds of percent an
# hour. Under a minute, a climb of one tick or less is refused. A climb of two or more ticks is a fast
# burn whatever the rounding, so it is taken at its lower bound, one tick less over the minimum: never
# refused, and never a rate calmer than the rows prove.
$RateMinSpanMinutes = 1.0
# THE READ WIDENS WHILE FOREIGN ROWS MAY HIDE THIS ROOT'S, up to this many lines. Foreign rows are
# skipped, so a fixed tail of them could hold none of this root's rows and leave no rate, which turns a
# burn into a clear level. Past the bound, too few of this root's rows is a refusal, never no rate.
$RateTailLines = 400
$RateMaxTailLines = 6400
function New-RateRefusal([string]$Why) { [pscustomobject]@{ PctPerHour = $null; Refused = $Why; Note = $null; Fallback = $null; FallbackKind = $null } }

# THE PRE-GUARD RATE, KEPT AS A FLOOR UNDER EVERY GUARD ABOVE (BACKLOG #5494). The guards in
# Get-GuardedRate refuse or reshape rows the previous code read as a rate, and a refusal or a calmer number
# must not turn a stop that code made into a review or a clear. So this is the previous computation,
# unchanged: the last 400 lines, no root test, raw ages, no minimum span. Get-Rate never returns a rate
# below it, and a refusal carries it as Fallback wherever it rises, which Get-WindowReport still
# projects from.
function Get-PreGuardRate($CurrentResetEpoch) {
    $rows = @()
    try {
        foreach ($line in (Get-Content -LiteralPath $histPath -Tail 400 -ErrorAction Stop)) {
            try { $r = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
            $observed = Get-Percentage $r.seven_day
            if ($null -eq $observed) { continue }
            if ($CurrentResetEpoch -and ($r.seven_reset -ne $CurrentResetEpoch)) { continue }
            $age = Get-AgeMinutes $r.at
            if ($null -eq $age -or $age -gt $RateWindowMinutes) { continue }
            $rows += [pscustomobject]@{ AgeMin = $age; Pct = $observed }
        }
    } catch { return $null }
    if ($rows.Count -lt 2) { return $null }
    $oldest = $rows | Sort-Object AgeMin -Descending | Select-Object -First 1
    $newestRow = $rows | Sort-Object AgeMin | Select-Object -First 1
    $spanH = ($oldest.AgeMin - $newestRow.AgeMin) / 60.0
    if ($spanH -le 0) { return $null }
    $delta = ($rows | Sort-Object Pct -Descending | Select-Object -First 1).Pct - $oldest.Pct
    return [math]::Round($delta / $spanH, 2)
}

function Get-Rate($CurrentResetEpoch, [string]$ReadRoot) {
    if (-not (Test-Path -LiteralPath $histPath)) { return $null }
    $guarded = Get-GuardedRate -CurrentResetEpoch $CurrentResetEpoch -ReadRoot $ReadRoot
    $preGuard = Get-PreGuardRate -CurrentResetEpoch $CurrentResetEpoch
    if ($guarded.Refused) {
        # A kind is named only beside a rate, so no caller reads a fallback that does not exist.
        if ($null -ne $preGuard) { $guarded.Fallback = $preGuard; $guarded.FallbackKind = 'unguarded' }
        return $guarded
    }
    if ($null -eq $preGuard -or $preGuard -le 0) {
        # THE PRE-GUARD CODE HAD NO RISING RATE, SO ITS LEVEL BACKSTOP STOOD, and a small positive guarded
        # rate would lift it, turning that code's HIT at the level into OK. So a rising guarded rate it did
        # not see, from rows the widened read reached or from a span it read as 0, is refused with itself as
        # the Fallback: it still projects, and short of CRITICAL the level backs it as before (BACKLOG
        # #5494). STRICTER THAN BEFORE: a run-out it projects inside the gate's rung halts where the
        # pre-guard code had no rate to halt on, and below the level the gate answers REVIEW where that
        # code answered OK.
        if ($guarded -and $guarded.PctPerHour -gt 0) {
            $r = New-RateRefusal "this root's history rows give a rising rate that the unguarded read of the last 400 rows does not, so it is not taken as a measured rate"
            $r.Note = $guarded.Note
            $r.Fallback = $guarded.PctPerHour
            $r.FallbackKind = 'guarded'
            return $r
        }
        return $guarded
    }
    # The pre-guard read has a rising rate where the guarded read has none. It counts rows stamped with
    # another root, which the guarded read skips, so this is not a measured rate of this root's; and it is
    # not no rate either, since the pre-guard code would have projected from it.
    if (-not $guarded -or $guarded.PctPerHour -le 0) {
        $r = New-RateRefusal "this root's history rows give no rising rate, but the unguarded read of the history, which counts rows stamped with another root, climbs, so no rate of this root's from them"
        if ($guarded) { $r.Note = $guarded.Note }
        $r.Fallback = $preGuard
        $r.FallbackKind = 'unguarded'
        return $r
    }
    if ($preGuard -gt $guarded.PctPerHour) { $guarded.PctPerHour = $preGuard }
    return $guarded
}

function Get-GuardedRate($CurrentResetEpoch, [string]$ReadRoot) {
    $rows = @()
    $aheadPct = @()
    $foreign = 0
    $complete = $false
    try {
        $tail = $RateTailLines
        while ($true) {
            $lines = @(Get-Content -LiteralPath $histPath -Tail $tail -ErrorAction Stop)
            $rows = @()
            $aheadPct = @()
            $foreign = 0
            foreach ($line in $lines) {
                try { $r = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
                # Carried forward, absent or not a percentage: not an observation. A NaN row would turn the
                # whole rate into NaN and clear a burn, and a blank row reads as 0 and fakes one.
                $observed = Get-Percentage $r.seven_day
                if ($null -eq $observed) { continue }
                # ANOTHER ROOT'S ROW IS ANOTHER POOL. A collector of another root wired to publish here writes
                # its rows into this history, stamped with the root that observed them. Skipped by the
                # window's own test, so an unstamped or unset row still counts (finding S33-100).
                if (-not (Test-WindowFromRoot $r $ReadRoot)) { $foreign++; continue }
                if ($CurrentResetEpoch -and ($r.seven_reset -ne $CurrentResetEpoch)) { continue }  # a previous window
                $age = Get-AgeMinutes $r.at
                if ($null -eq $age -or $age -gt $RateWindowMinutes) { continue }
                if ($age -lt -$RateClockSkewMinutes) { $aheadPct += $observed; continue }
                $rows += [pscustomobject]@{ AgeMin = $age; Pct = $observed; Reset = [string]$r.seven_reset }
            }
            # WIDENED ONLY WHILE FOREIGN ROWS MAY HIDE THIS ROOT'S. Done once two rows of this root's are
            # in hand, once no row was another root's, or once the file is read whole. No row's date ends
            # the read, because one wrong date at the boundary would end it early.
            if ($rows.Count -ge 2 -or -not $foreign -or $lines.Count -lt $tail) { $complete = $true; break }
            if ($tail -ge $RateMaxTailLines) { break }
            $tail *= 4
        }
    } catch { return (New-RateRefusal "the history at $histPath could not be read: $($_.Exception.Message)") }
    $note = $null
    if ($aheadPct.Count) {
        $note = "$($aheadPct.Count) history row(s) dated more than $RateClockSkewMinutes min in the FUTURE were left out of the span and kept as a level -- clock skew or a bad timestamp; fixing the clock does not clear a row already written, remove it from $histPath"
    }
    if (-not $complete -and $foreign -and $rows.Count -lt 2) {
        return (New-RateRefusal "$foreign of the last $($lines.Count) history rows are stamped with another root and fewer than two are this root's, so this root's rows may lie further back; no rate from them")
    }
    if ($rows.Count -lt 2) {                                            # one point is a reading, not a rate
        if ($note) { return (New-RateRefusal "$note; fewer than two rows are left, so no rate from them") }
        return $null
    }
    # WITH NO RESET ON THE READING, THE FILTER ABOVE CANNOT RUN, so the rows are tested for a reset
    # themselves: a change in their reset column, or a fall in their percentage, since usage does not
    # fall inside a window. Rows across a reset are two pools, and their rate is either diluted or a
    # spike. Which of them belong to the reading is not known, so none is used. A fall can also be an
    # idle session's older number, which the collector publishes when no reset is known, or a row
    # reordered by a backward clock step; neither leaves a rate to trust, and the reason says so.
    # -Stable, so rows tied on their rounded age keep the order they were appended in.
    $inTime = @($rows | Sort-Object AgeMin -Descending -Stable)
    if (-not $CurrentResetEpoch) {
        for ($i = 1; $i -lt $inTime.Count; $i++) {
            if ($inTime[$i].Reset -ne $inTime[$i - 1].Reset -or $inTime[$i].Pct -lt $inTime[$i - 1].Pct) {
                return (New-RateRefusal "this reading carries no reset time, and its history rows change reset or fall: a reset, an idle session's older number or a clock step, so no rate from them")
            }
        }
    }
    $oldest = $inTime[0]
    # THE SPAN RUNS FROM THE OLDEST ROW TO THE NEWEST ROW, ON RAW AGES. So a burn that stopped keeps
    # reading as a burn until its rows leave the window, and one tick a minute or two apart reads as a
    # fast burn. Both can stop work on a pool that has room, and a false stop is the safe direction.
    $newestRow = $inTime[-1]
    $spanMin = $oldest.AgeMin - $newestRow.AgeMin
    # THE HIGHEST PERCENTAGE IS THE LEVEL IT REACHED, a row set aside for its date included. Usage does
    # not fall inside a window, and a row's date can be wrong, so a low row ahead of the clock cannot turn
    # the rate negative and clear a burn.
    $delta = (@($rows.Pct) + $aheadPct | Measure-Object -Maximum).Maximum - $oldest.Pct
    # Rounded, because a difference of two rounded doubles can land a hair under 1.0.
    if ([math]::Round($spanMin, 1) -lt $RateMinSpanMinutes) {
        if ($delta -lt 2) {
            return (New-RateRefusal "the history rows span $([math]::Round($spanMin, 1)) min, under the $RateMinSpanMinutes-min minimum, and climb one tick or less, so no rate from them")
        }
        $spanMin = $RateMinSpanMinutes
        $delta -= 1
    }
    return [pscustomobject]@{
        PctPerHour = [math]::Round($delta / ($spanMin / 60.0), 2)
        Refused    = $null
        Note       = $note
        Fallback   = $null
        Samples    = $rows.Count
        SpanMin    = [math]::Round($spanMin, 1)
    }
}

# ONE DEFINITION of the per-window cross-root test. The single-root reader and the -AllRoots survey
# both call it, because two statements of one rule is exactly how the survey came to print a
# percentage that the reader four lines above had just refused.
function Test-WindowFromRoot($w, [string]$ReadRoot) {
    if (-not $w) { return $true }
    $e = [string]$w.config_root_env
    if (-not $e -or $e -eq "unset" -or -not $ReadRoot) { return $true }
    return [bool](Test-SameRoot $e $ReadRoot)
}

# A READING WHOSE RESET HAS PASSED DESCRIBES A WINDOW THAT IS GONE. Its level says nothing about the
# window now running, so it is no current reading, in either direction: a gone 99 must not stop work on
# a refilled pool, and a gone 40 must not clear work on a spent one. One definition, for the same reason
# as the test above.
function Test-WindowResetPassed($w) {
    $epoch = $w.resets_at_epoch -as [long]
    return [bool]($epoch -and $epoch -le [System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
}

# A number out of JSON, or $null. usage-collect.ps1 and the spawn hook hold the same function, because
# each must survive without the others; tests/test_coord_usage.py pins the copies equal.
function Get-Finite($Value) {
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [bool]) { return $null }
    $d = $Value -as [double]
    if ($null -eq $d -or -not [double]::IsFinite($d)) { return $null }
    return $d
}

# A percentage out of JSON, or $null: a finite number, and not below 0. usage-collect.ps1 holds the same
# function and says why a numeric string counts and a reading over 100 stays a number;
# tests/test_coord_usage.py pins them.
function Get-Percentage($Value) {
    if ($Value -is [string]) {
        $parsed = 0.0
        $style = [System.Globalization.NumberStyles]::Float
        $culture = [System.Globalization.CultureInfo]::InvariantCulture
        if (-not [double]::TryParse($Value, $style, $culture, [ref]$parsed)) { return $null }
        $Value = $parsed
    }
    $d = Get-Finite $Value
    if ($null -eq $d -or $d -lt 0) { return $null }
    return $d
}

# A WINDOW WITH NO NUMBER HOLDS NO READING. `[double]$null` and `[double]""` are both 0, NaN compares false
# with every level, a negative is below every level, and an object, an array or a date casts to nothing,
# so each of those read OK or worse. Anything Get-Percentage refuses is refused here, and no bare cast
# reads this field. One definition, as above.
function Test-WindowHasNumber($w) {
    return ($null -ne (Get-Percentage $w.used_percentage))
}

# ONE LINE PER CONFIG ROOT, AND NOTHING COMPUTED ACROSS THEM. Each row is validated against ITS OWN
# root, which is why the refusal below compares to the read-from root rather than the reader's -- with
# the other comparison every row but this session's would render as a refusal.
function Get-RootSummary([string]$Root) {
    $sd = Get-UsageStateDir $Root
    $lp = Join-Path $sd "latest.json"
    $s = [ordered]@{ root = $Root; state_dir = $sd; published = $false; note = ""; seven = $null; age_min = $null; stale = $false; dated_ahead = $false; available = $true; pending_from = $null }
    # THE SURVEY IS WHERE A CANCELLED ACCOUNT DOES ITS DAMAGE, because the survey is the only place
    # accounts are COMPARED -- and a dead one presents as the emptiest pool in the list. Checked per
    # row against that row's own root, before its document is opened, for the same ordering reason the
    # single-root read states: a leftover latest.json under a cancelled root must never answer first.
    $av = Get-RootUnavailability -StateDir $sd
    if ($av.state -in @('UNAVAILABLE', 'MALFORMED')) {
        $s.available = $false
        $marked = if ($av.marked_at) { ", marked $($av.marked_at)" } else { "" }
        $s.note = if ($av.state -eq 'MALFORMED') { "UNAVAILABLE -- the marker is damaged, refusing fail-closed" } else { "UNAVAILABLE -- $($av.reason)$marked" }
        return $s
    }
    if ($av.state -eq 'PENDING') { $s.pending_from = $av.effective_from }
    $d = $null
    try { $d = Get-Content -LiteralPath $lp -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { }
    # THIS ROW'S CLOCK, read after its document is opened, so Get-AgeMinutes and Test-DatedAfterNow
    # below see the order Test-DatedAfterNow states: a reading written a moment ago is never dated after
    # it. It shadows the script's $nowUtc for this function's callees only.
    $nowUtc = (Get-Date).ToUniversalTime()
    if (-not $d) {
        $dx = Get-StatusLineDiagnosis $Root $sd
        $s.note = "never published  [statusLine: $($dx.state)]"
        return $s
    }
    $env_ = [string]$d.published_by.config_root_env
    if ($env_ -and $env_ -ne "unset" -and -not (Test-SameRoot $env_ $Root)) {
        $s.note = "REFUSED -- stamped with a different config root ($env_)"
        return $s
    }
    $s.published = $true
    # THE SURVEY IS THE ONLY PLACE ACCOUNTS ARE COMPARED, so it is where the cross-root refusal
    # matters most -- and it was the one place it did not run. Checking only the DOCUMENT stamp passes
    # a carry-forward: the document was written by this root and sits under this root, while the
    # numbers inside came from another. Measured: the single-root reader refused the window and the
    # survey four lines later printed it as this root's own.
    $sevenOurs = Test-WindowFromRoot $d.seven_day $Root
    $sevenGone = Test-WindowResetPassed $d.seven_day
    $s.seven = if ($d.seven_day -and $sevenOurs -and -not $sevenGone -and (Test-WindowHasNumber $d.seven_day)) { Get-Percentage $d.seven_day.used_percentage } else { $null }
    # AGED BY ITS WINDOW, NOT BY THE DOCUMENT. The collector rewrites the document stamp on EVERY
    # fire, including a pure carry-forward, so it dates the last fire and not the observation -- a
    # six-hour-old reading rendered as "[seen 0 min ago]".
    $sa = if ($d.seven_day) { Get-AgeMinutes $d.seven_day.captured_at } else { $null }
    # The document stamp is the fallback only when the window carries none, which keeps pre-change
    # documents and hand-written fixtures readable.
    $s.age_min = if ($null -ne $sa) { $sa } else { Get-AgeMinutes $d.captured_at }
    # BOUNDED BOTH WAYS, as the single-root reader is. A reading dated after now has a negative age,
    # which passes `age -gt max` unconditionally and rendered as fresh.
    $aheadOf = if ($null -ne $sa) { $d.seven_day.captured_at } else { $d.captured_at }
    $datedAhead = Test-DatedAfterNow $aheadOf
    $s.dated_ahead = $datedAhead
    $s.stale = ($null -eq $s.age_min) -or ($s.age_min -gt $MaxAgeMinutes) -or $datedAhead
    if (-not $sevenOurs) {
        $s.note = "REFUSED -- this window was observed under a DIFFERENT config root"
    }
    elseif ($sevenGone) { $s.note = "no current reading: this window's reset has passed" }
    elseif (-not $env_ -or $env_ -eq "unset") { $s.note = "provenance UNVERIFIED" }
    if ($datedAhead) {
        $s.note = ("reading is dated in the FUTURE -- clock skew or a bad timestamp" + $(if ($s.note) { " -- $($s.note)" } else { "" }))
    }
    # A PENDING CANCELLATION RIDES BESIDE THE NUMBERS RATHER THAN REPLACING THEM. The pool is still
    # live until that date, so suppressing the percentage would throw away a reading that is true and
    # spendable today; the end date is what the reader would otherwise have no way to know.
    if ($s.pending_from) {
        $s.note = ("cancelled, still live until $($s.pending_from)" + $(if ($s.note) { " -- $($s.note)" } else { "" }))
    }
    return $s
}

function Write-Survey {
    if ($survey) {
        Write-Host ""
        Write-Host "  Config roots under $HomeDir matching the launcher name shape, plus this session's."
        Write-Host "  A survey -- nothing is summed across accounts:"
        foreach ($s in $survey) {
            $mark = if (Test-SameRoot $s.root $readRoot) { "  <- this session" } else { "" }
            # AN UNAVAILABLE ROOT IS NOT PRINTED IN THE "nothing here" COLOUR. Every other unpublished row
            # is DarkGray because it means "no reading yet", and a cancelled account rendered identically
            # would be read as one more root waiting to warm up -- which is precisely the misreading the
            # marker exists to end. It gets its own colour so the eye separates them in a five-row list.
            if (-not $s.available) {
                Write-Host ("    {0,-46} {1}{2}" -f $s.root, $s.note, $mark) -ForegroundColor Magenta
            }
            elseif ($s.published) {
                $v = if ($null -ne $s.seven) { "7d {0,3:0}%" -f $s.seven } else { "7d   -" }
                # Two branches rather than a computed -ForegroundColor: passing $null to that parameter
                # throws ("Cannot convert null to type System.ConsoleColor"), measured.
                if ($s.dated_ahead) {
                    Write-Host ("    {0,-46} {1}   [STALE -- dated {2} min ahead of now]{3}" -f $s.root, $v, [math]::Abs([double]$s.age_min), $mark) -ForegroundColor DarkGray
                }
                elseif ($s.stale) {
                    Write-Host ("    {0,-46} {1}   [STALE -- confirmed {2} min ago, max {3}]{4}" -f $s.root, $v, $s.age_min, $MaxAgeMinutes, $mark) -ForegroundColor DarkGray
                }
                else {
                    Write-Host ("    {0,-46} {1}   [confirmed {2} min ago]{3}" -f $s.root, $v, $s.age_min, $mark)
                }
                if ($s.note) { Write-Host ("    {0,-46} {1}" -f "", $s.note) -ForegroundColor DarkGray }
            }
            else {
                Write-Host ("    {0,-46} {1}{2}" -f $s.root, $s.note, $mark) -ForegroundColor DarkGray
            }
        }
        # ENUMERATED BY A DIFFERENT RULE, so the survey cannot confirm its own predicate. The rows above
        # come from an anchored, case-sensitive name shape; this pass finds every ~/.claude* directory
        # carrying a settings.json and names any the survey did not cover. Without it, a root spelled
        # `.Claude-Account-7` and burning quota would be absent from a list the operator reads as complete.
        foreach ($c in @(Get-ClaudeConfigCandidates -HomeDir $HomeDir)) {
            if ($survey | Where-Object { Test-SameRoot $_.root $c.FullName }) { continue }
            Write-Host ("    {0,-46} not surveyed -- carries a settings.json but is not a launcher-shaped root name" -f $c.Name) -ForegroundColor Yellow
        }
    }
}

# HONESTY RULE 5, AND IT RUNS BEFORE ANYTHING IS READ. Checking availability after loading latest.json
# would leave a leftover document able to answer first on the JSON path, and the whole hazard here is a
# frozen low percentage on a dead account reading as headroom. There is no ordering in which a stale
# number should win over "this account has no subscription", so the marker is consulted at the top.
$avail = Get-RootUnavailability -StateDir $StateDir

# The survey, taken before this root's own early exits so each of them can print it. Every row checks
# its own root's marker before opening its document, as the read above does.
$survey = $null
if ($AllRoots) {
    $survey = @()
    foreach ($r in @(Get-LaunchableConfigRoots -HomeDir $HomeDir)) { $survey += Get-RootSummary $r }
    if ($rootInfo -and -not ($survey | Where-Object { Test-SameRoot $_.root $readRoot })) {
        $survey += Get-RootSummary $readRoot
    }
}

if ($avail.state -in @('UNAVAILABLE', 'MALFORMED')) {
    $availRoot = Split-Path $StateDir -Parent
    # NO seven_day KEY AT ALL, deliberately. Emitting it as null would let a consumer that reaches
    # straight for a percentage read this as a window that merely has not published yet. Its absence
    # is what forces the state to be looked at.
    if ($Json) {
        [ordered]@{
            state          = "UNAVAILABLE"
            exit_code      = 21
            reason         = $avail.reason
            marker_state   = $avail.state
            marker_path    = $avail.marker_path
            marked_at      = $avail.marked_at
            marked_by      = $avail.marked_by
            effective_from = $avail.effective_from
            advice         = "There is no pool here to spend. Do not send work to this account, and do not read a quiet publish directory under it as spare capacity."
            config_root    = $availRoot
            config_root_source = $(if ($script:GaveStateDir) { "-StateDir" } elseif ($rootInfo) { $rootInfo.Source } else { "unknown" })
            state_dir      = $StateDir
            roots          = $survey
        } | ConvertTo-Json -Compress -Depth 6 | Write-Output
    }
    else {
        Write-Host ""
        Write-Host "Claude account usage  --  UNAVAILABLE" -ForegroundColor Magenta
        Write-Host "  config root: $availRoot" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  This account has NO SUBSCRIPTION. There is no pool here to be a percentage of." -ForegroundColor Magenta
        Write-Host "  reason: $($avail.reason)"
        if ($avail.marked_at) { Write-Host "  marked: $($avail.marked_at)$(if ($avail.marked_by) { " by $($avail.marked_by)" })" -ForegroundColor DarkGray }
        Write-Host "  marker: $($avail.marker_path)" -ForegroundColor DarkGray
        if ($avail.state -eq 'MALFORMED') {
            Write-Host ""
            Write-Host "  The marker itself is damaged, so this is a FAIL-CLOSED refusal." -ForegroundColor Yellow
            Write-Host "  Fix or remove it:" -ForegroundColor Yellow
            Write-Host "    pwsh -NoProfile -File scripts\coord\account-availability.ps1 -Status -ConfigDir `"$availRoot`"" -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  A dead account never burns quota, so a quiet publish directory under it looks exactly"
        Write-Host "  like an idle account with a full pool. That is what this marker exists to stop."
        Write-Survey
        Write-Host ""
    }
    exit 21
}

$latestPath = Join-Path $StateDir "latest.json"
$histPath = Join-Path $StateDir "history.jsonl"

$doc = $null
try { $doc = Get-Content -LiteralPath $latestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { }

$rootSource = if ($script:GaveStateDir) { "-StateDir" } elseif ($rootInfo) { $rootInfo.Source } else { "unknown" }

# DIAGNOSED ON EVERY RUN, NOT ONLY WHEN THERE IS NOTHING TO READ. An earlier version computed this
# inside the no-data branch, which made WIRED_ELSEWHERE -- the arm this diagnosis exists for --
# unreachable in the case where it misleads most: a root now wired to publish into a SIBLING still has
# its own older latest.json, so the reader served that stale percentage as current for twenty minutes
# and then said "no live session is publishing", which is also false. The session is publishing; it is
# publishing somewhere else, and nothing in the output said so.
$dx = Get-StatusLineDiagnosis $readRoot $StateDir

if (-not $doc) {
    if ($Json) {
        [ordered]@{
            state             = "UNKNOWN"
            reason            = "no data"
            path              = $latestPath
            config_root       = $readRoot
            config_root_source = $rootSource
            settings_path     = $dx.settings_path
            statusline_state  = $dx.state
            # THE CAUSE AND THE FIX TRAVEL WITH THE STATE (BACKLOG #1459). The spawn hook reads only
            # this document, and a bare state name gave it nothing to say but UNKNOWN.
            statusline_line   = $dx.line
            statusline_remedy = @($dx.remedy)
            state_dir         = $StateDir
            wired_state_dir   = $dx.wired_state_dir
            wired_collector   = $dx.wired_collector
            roots             = $survey
        } | ConvertTo-Json -Compress -Depth 6 | Write-Output
    }
    else {
        Write-Host ""
        Write-Host "NO USAGE DATA. Nothing has published to $latestPath." -ForegroundColor Yellow
        Write-Host "  config root : $readRoot   (from $rootSource)"
        Write-Host "  settings    : $($dx.settings_path)"
        Write-Host "  statusLine  : $($dx.line)"
        Write-Host ""
        foreach ($l in $dx.remedy) { Write-Host "  $l" }
        Write-Host ""
        Write-Host "  This reads the FILE. A file that carries the statusLine is not the same as a statusLine that FIRED."
        Write-Survey
        Write-Host ""
    }
    exit 20
}

# RULE 4, THE REFUSAL. Compared against the READ-FROM root -- the root the document actually sits
# under -- and NOT against the reader's own root. Those are identical on the default path, but
# comparing against the reader's root would break the two invocations that exist precisely to look
# elsewhere: the documented single-root peek (-StateDir <other root>) and every row of the -AllRoots
# survey but one. It still catches the failure it exists for: a reader in A opens A's file, the stamp
# says B, B is not A, refuse.
#
# THE STAMP IT GATES ON IS config_root_env, NOT config_root. config_root is derived from the write
# path, so it agrees with the write path by construction and could never detect a mis-wire.
$stampEnv = [string]$doc.published_by.config_root_env
$provenance = "OK"
if ($stampEnv -and $stampEnv -ne "unset") {
    if (-not (Test-SameRoot $stampEnv $readRoot)) {
        $reason = "published from a DIFFERENT config root ($stampEnv); this document sits under $readRoot -- refusing to report another account's headroom as this session's"
        if ($Json) { [ordered]@{ state = "UNKNOWN"; reason = $reason; path = $latestPath; config_root = $readRoot; provenance = "FOREIGN"; roots = $survey } | ConvertTo-Json -Compress -Depth 6 | Write-Output }
        else { Write-Host ""; Write-Host "UNKNOWN. $reason" -ForegroundColor Yellow; Write-Survey; Write-Host "" }
        exit 20
    }
}
else {
    # ABSENCE IS UNVERIFIABLE PROVENANCE, NOT WRONG PROVENANCE -- so the reading is used, and the fact
    # that the guard could not run is stated on every line of output rather than assumed away. It is
    # also what keeps every hand-written fixture and every pre-change document readable.
    $provenance = "UNVERIFIED"
}

$nowUtc = (Get-Date).ToUniversalTime()


# The band this reader calls "at the ceiling". A fresh reading here stops work on any provenance, so a
# stale one with its reset ahead must too; see level_floor below. Get-DecisionCostRung holds its own 98.
$CeilingPct = 98

function Get-WindowReport($w, [string]$ReadRoot) {
    $Label = "weekly (7d)"
    if (-not $w) {
        return [ordered]@{ label = $Label; state = "UNKNOWN"; reason = "never published"; used_percentage = $null }
    }
    # RULE 4, PER WINDOW. A window carries the config root that OBSERVED it, and the carry-forward keeps
    # that stamp rather than restamping -- so a percentage that came from another account is caught here
    # even when the document around it was written by this root. The document-level check cannot see
    # that hop: it compares the writer to the directory, and both are correct.
    $wEnv = [string]$w.config_root_env
    if (-not (Test-WindowFromRoot $w $ReadRoot)) {
        return [ordered]@{
            label           = $Label
            state           = "UNKNOWN"
            reason          = "this window was observed under a DIFFERENT config root ($wEnv) and carried into a document under $ReadRoot -- refusing to report another account's headroom"
            used_percentage = $null
        }
    }
    if (Test-WindowResetPassed $w) {
        return [ordered]@{ label = $Label; state = "UNKNOWN"; reason = "no current reading: this window's reset has passed"; used_percentage = $null }
    }
    if (-not (Test-WindowHasNumber $w)) {
        return [ordered]@{ label = $Label; state = "UNKNOWN"; reason = "no current reading: this window carries no percentage"; used_percentage = $null }
    }
    $age = Get-AgeMinutes $w.captured_at
    $pct = Get-Percentage $w.used_percentage
    $resetEpoch = $w.resets_at_epoch
    $minsToReset = $null
    $secsToReset = $null
    $span = $null
    if ($resetEpoch) {
        try { $span = ([System.DateTimeOffset]::FromUnixTimeSeconds([long]$resetEpoch) - [System.DateTimeOffset]::UtcNow).TotalSeconds } catch { }
    }
    # The reset can pass between Test-WindowResetPassed above and the read here. That is the same gone
    # window, by the same -le test, never a live reading with a zero or negative countdown.
    if ($null -ne $span -and $span -le 0) {
        return [ordered]@{ label = $Label; state = "UNKNOWN"; reason = "no current reading: this window's reset has passed"; used_percentage = $null }
    }
    if ($null -ne $span) {
        # ROUNDED, as before, for the run-out bands below and the decision gate; never printed as the
        # countdown, because 59m50s rounds to 60 and reads 1h00m (BACKLOG #5877).
        $minsToReset = [math]::Round($span / 60.0, 0)
        # TRUNCATED, for the countdown the printers show, as the status line counts down.
        $secsToReset = [long][math]::Floor($span)
    }

    $o = [ordered]@{
        label            = $Label
        used_percentage  = $pct
        reading_age_min  = $age
        resets_at        = $w.resets_at
        minutes_to_reset = $minsToReset
        seconds_to_reset = $secsToReset
        rate_pct_per_hr  = $null
        # Why the history rows gave no rate on a FRESH reading, or $null. See Get-Rate. A stale reading's
        # refusal goes in its reason only, so Get-DecisionCostRung can read this as "fresh, level only".
        rate_refused     = $null
        rate_fallback    = $null
        projected_at_reset = $null
        minutes_to_empty = $null
        # Set only on a reading past -MaxAgeMinutes with its reset ahead and inside one 7-day window, and
        # with trusted provenance unless it is at the ceiling. Usage does not fall inside a reset period,
        # so such a reading says the window has reached at least this level, unless the reset has moved
        # or usage did fall. Past -MaxAgeMinutes means nothing confirmed the number: an idle session's
        # repeat does not refresh its age, and a live session's does only once its mark is written.
        # Get-DecisionCostRung halts on it at the level or the ceiling. The verdict below reads it at the
        # ceiling, and the spawn hook prints it. A reading dated after now sets it too, on its own terms
        # below. At least an undateable reading and a stale one with no reset set nothing.
        level_floor      = $null
        # So the provenance test below can leave such a reading's floor alone.
        dated_ahead      = $false
        state            = "OK"
        reason           = ""
    }

    # RULE 2: a stale reading is reported, and projected only to find a run-out. It clears nothing.
    #
    # The lower bound is not defensive tidying. An age is a subtraction of two clocks, and any bug or skew
    # that makes it negative would pass an `age -gt max` test unconditionally -- the staleness guard would
    # then be permanently disarmed while looking present. Bound it BOTH ways so a nonsensical age is
    # reported as nonsense rather than silently accepted as fresh. Test-DatedAfterNow is that lower bound,
    # and the end of this function says what such a reading does.
    if ($null -eq $age -or $age -gt $MaxAgeMinutes) {
        $o.state = "UNKNOWN"
        $o.reason = if ($null -eq $age) { "reading is undateable" }
        # NO CAUSAL CLAIM. This used to read "-- no live session is publishing", which nothing here
        # checks and which is often false: a session may be publishing perfectly well, into another
        # root. The mis-wire warning printed above the numbers names that case; this line states the
        # age and stops.
        else { "reading is $age min old (max $MaxAgeMinutes)" }
        # A window lasts 10080 minutes, so a reading older than that before its reset cannot belong to
        # that reset. The one minute is the rounding of the two values added here. An unstamped window
        # cannot be tied to this account, which counts only below the ceiling; the document's stamp and
        # the wiring are tested below. A window stamped with another root returned above.
        $fitsAWeek = $null -ne $minsToReset -and ($age + $minsToReset) -le 10081
        $stamped = $wEnv -and $wEnv -ne "unset"
        if ($age -gt $MaxAgeMinutes -and $fitsAWeek -and ($stamped -or $pct -ge $CeilingPct)) { $o.level_floor = $pct }
        # A PROJECTED RUN-OUT STILL STOPS WORK ON A STALE READING. Its history rows are as real as they
        # were, and the code before the weekly amendment restamped an idle repeat as fresh and projected
        # from this same number. Short of a run-out nothing is projected, so a stale number clears nothing.
        #
        # COUNTED FROM NOW, NOT FROM THE READING. The reset and the gate's HoldMin are counted from now,
        # so the run-out is too: the reading's age is taken off. A run-out already past is 0, which the
        # gate hits on, and its reason says it has passed rather than naming a moment already gone.
        if ($age -gt $MaxAgeMinutes) {
            $rate = Get-Rate -CurrentResetEpoch $resetEpoch -ReadRoot $ReadRoot
            if ($rate.Note) { $o.reason = "$($o.reason); $($rate.Note)" }
            # A REFUSED RATE STILL PROJECTS FROM ITS FALLBACK, the pre-guard rate or, where that does not
            # rise, the guarded one (BACKLOG #5494). So a refusal never drops a run-out the pre-guard code
            # would have stopped on; on a guarded fallback it can grade one that code had no rate for,
            # which is stricter than before.
            $useRate = $null
            if ($rate.Refused) { $o.reason = "$($o.reason); $($rate.Refused)"; $useRate = $rate.Fallback }
            elseif ($rate) { $useRate = $rate.PctPerHour }
            if ($null -ne $useRate -and $useRate -gt 0) {
                # The tense is chosen on the unrounded value, so a run-out seconds ahead is not "already".
                $fromNow = (100.0 - $pct) / $useRate * 60.0 - $age
                $toEmpty = [math]::Max(0.0, [math]::Round($fromNow, 0))
                if ($null -eq $minsToReset -or $fromNow -lt $minsToReset) {
                    $o.state = "CRITICAL"
                    $o.rate_pct_per_hr = $useRate
                    $o.minutes_to_empty = $toEmpty
                    $o.reason = if ($fromNow -le 0) {
                        "projected from its history rows to have already hit 100%, about $([math]::Abs([math]::Round($fromNow, 0))) min ago; $($o.reason)"
                    }
                    else { "projected from its history rows to hit 100% about $toEmpty min from now; $($o.reason)" }
                }
            }
        }
        return $o
    }

    # A FRESH READING IS PROJECTED FROM NOW TOO, as the stale branch above is: the reset and the gate's
    # HoldMin are counted from now, so the minutes since the reading come off the run-out and onto the
    # burn to the reset. A reading dated ahead takes nothing off.
    $elapsed = [math]::Max(0.0, [double]$age)
    $rate = Get-Rate -CurrentResetEpoch $resetEpoch -ReadRoot $ReadRoot
    # A REFUSED RATE IS PROJECTED FROM ITS FALLBACK, the pre-guard rate or, where that does not rise, the
    # guarded one. On an unguarded fallback a run-out the pre-guard code graded CRITICAL stays CRITICAL and
    # the gate can still halt on it; on a guarded fallback that code had no rate, so a CRITICAL here is
    # stricter than before. Short of CRITICAL the refusal below reads UNKNOWN and, with a reset, clears
    # the fallback's numbers, which measure nothing this reader trusts.
    # rate_fallback is published only beside a fallback rate, and cleared with it.
    $useRate = $null
    if ($rate.Refused) {
        $o.rate_refused = $rate.Refused
        if ($null -ne $rate.Fallback) { $o.rate_fallback = $rate.FallbackKind }
        $useRate = $rate.Fallback
    }
    elseif ($rate) { $useRate = $rate.PctPerHour }
    if ($null -ne $useRate) {
        $o.rate_pct_per_hr = $useRate
        if ($null -ne $minsToReset -and $minsToReset -gt 0) {
            $o.projected_at_reset = [math]::Round([math]::Min(100.0, $pct + $useRate * (($minsToReset + $elapsed) / 60.0)), 1)
        }
        if ($useRate -gt 0) {
            $o.minutes_to_empty = [math]::Max(0.0, [math]::Round((100.0 - $pct) / $useRate * 60.0 - $elapsed, 0))
        }
    }
    elseif (-not $rate.Refused) {
        $o.reason = "fewer than two of this root's history rows in this window, so no rate"
    }

    # Bands. The question is not "is the number big" but "does it run out before it resets".
    if ($pct -ge $CeilingPct) { $o.state = "CRITICAL"; $o.reason = "at the ceiling" }
    elseif ($null -ne $o.minutes_to_empty -and $null -ne $minsToReset -and $o.minutes_to_empty -lt $minsToReset) {
        $o.state = "CRITICAL"
        $o.reason = "projected to hit 100% in ~$($o.minutes_to_empty) min, $($minsToReset - $o.minutes_to_empty) min before this window resets"
    }
    elseif ($pct -ge 85) {
        $o.state = "WARN"
        $o.reason = if ($null -eq $o.minutes_to_empty -or $null -eq $minsToReset) { "high, with no rising rate or no reset time, so nothing is projected" } else { "high, but not projected to run out before reset" }
    }
    elseif ($null -ne $o.projected_at_reset -and $o.projected_at_reset -ge 95) {
        $o.state = "WARN"; $o.reason = "projected to reach $($o.projected_at_reset)% by reset"
    }

    # A REFUSED RATE IS UNKNOWN BELOW THE CEILING, NEVER A BAND. The rows show a move nothing measured, so
    # neither OK nor WARN can come from them, and "no rate" would let the level clear it (BACKLOG #5494).
    # The number leads the reason, because the spawn hook prints only the reason of an UNKNOWN window.
    # Get-DecisionCostRung still holds the level as the backstop at its rung on such a reading.
    # WITH A RESET, the fallback's numbers go: short of CRITICAL its run-out falls after the reset, so
    # they can stop nothing. WITH NO RESET they stay, because there the gate halts on any run-out inside
    # its rung, and a reset nobody knows must not loosen that. On an unguarded fallback that is where the
    # pre-guard rate halted; on a guarded one the pre-guard code had no rate, so the halt is stricter.
    if ($o.rate_refused -and $o.state -ne "CRITICAL") {
        $o.state = "UNKNOWN"
        $o.reason = "$pct% used, but no trustworthy burn rate: $($o.rate_refused)"
        if ($null -ne $minsToReset -or $null -eq $o.minutes_to_empty) {
            $o.rate_pct_per_hr = $null
            $o.rate_fallback = $null
            $o.projected_at_reset = $null
            $o.minutes_to_empty = $null
        }
    }
    # CRITICAL ON THE FALLBACK RATE, the guarded rate refused: rate_refused stays set, and the reason names
    # the fallback's kind. On an unguarded fallback the gate halts where the pre-guard code halted; on a
    # guarded fallback that code had no rate, so a halt here is stricter than before. Either way it
    # reviews, rather than clears, where the run-out falls outside its rung.
    elseif ($o.rate_refused -and $pct -lt $CeilingPct) { $o.reason = "$($o.reason), by the history's $($o.rate_fallback) rate; $($o.rate_refused)" }
    if ($rate.Note) { $o.reason = if ($o.reason) { "$($o.reason); $($rate.Note)" } else { $rate.Note } }

    # A READING DATED AFTER NOW CAN STOP WORK AND CANNOT CLEAR IT. Nothing proves when it was taken, so it
    # is not fresh: it reads UNKNOWN, and OK or WARN cannot come from it. But a small backward clock step
    # dates a real reading ahead, and a stop must not lapse on one. So it keeps a level_floor at its number
    # on any provenance, with no test of its reset, as a fresh reading's level hit stands on any
    # provenance. A projection to run out before the reset stays CRITICAL, because the rate behind it may
    # be real and the gate needs the state to read it, and with no reset any projection does, because a
    # missing reset must not loosen the rung. At the ceiling the floor sets that verdict.
    if (Test-DatedAfterNow $w.captured_at) {
        $future = "reading is dated $([math]::Abs($age)) min in the FUTURE -- clock skew or a bad timestamp; refusing to trust it"
        # NOT FRESH, so no rate_refused or rate_fallback, which callers read as "a fresh reading with no
        # trustworthy rate". The refusal and the rows' Note stay in the reason: the arms below that replace
        # the reason carry them, and the one that appends keeps them where the code above put them.
        $kept = @(@($o.rate_refused, $rate.Note) | Where-Object { $_ })
        $futureKept = (@($future) + $kept) -join "; "
        $o.rate_refused = $null
        $o.rate_fallback = $null
        $o.dated_ahead = $true
        $o.level_floor = $pct
        if ($null -eq $minsToReset -and $null -ne $o.minutes_to_empty -and $pct -lt $CeilingPct) {
            $o.state = "CRITICAL"
            $o.reason = "projected to hit 100% in ~$($o.minutes_to_empty) min, with no reset time; $futureKept"
        }
        elseif ($o.state -eq "CRITICAL" -and $pct -lt $CeilingPct) { $o.reason = "$($o.reason); $future" }
        else {
            $o.state = "UNKNOWN"
            $o.reason = $futureKept
            $o.rate_pct_per_hr = $null
            $o.projected_at_reset = $null
            $o.minutes_to_empty = $null
        }
    }
    return $o
}

$seven = Get-WindowReport $doc.seven_day $readRoot

# NO "UNAVAILABLE" ENTRY, DELIBERATELY. It would be unreachable: Get-WindowReport only ever emits the
# four states below, and the UNAVAILABLE path exits far above this line. Adding it would also make this
# table disagree with the two sibling lists that have no UNAVAILABLE arm -- the $advice switch (which
# would fall through to "Normal working") and Show-Window's colours. The comment
# below already warns that two lists naming different states is how the prose and the exit code come to
# describe different situations; a fifth key here would be that defect, planted.
$rank = @{ "OK" = 0; "WARN" = 10; "CRITICAL" = 11; "UNKNOWN" = 20 }
# ONE LIST, READ TWICE. The warning printed below and the verdict computed here must name the same
# states, or the prose and the exit code describe different situations -- the two-instruments-
# disagreeing defect this whole change exists to remove, reproduced inside one script.
$dxUntrusted = @("WIRED_ELSEWHERE", "WIRED_LEGACY", "WIRED_COLLECTOR_MISSING", "FOREIGN_STATUSLINE",
    "NOT_WIRED_NO_SETTINGS", "NOT_WIRED_NO_STATUSLINE")

$overall = $seven.state

# BELOW THE CEILING, A FLOOR NEEDS TRUSTED PROVENANCE. It can hold a seat at HALT until the reset, which
# is too long a deferral on a number this reader cannot tie to this account. So a document with no
# verified stamp, or a root it does not trust, gets no floor and stays UNKNOWN. An explicit -StateDir is
# exempt from the wiring half, as it is from the verdict below: the operator named the directory.
#
# AT THE CEILING IT DOES NOT. A fresh reading there is a stop on any provenance, and an idle session's
# equal reading does not refresh the age, so this test would turn that stop into REVIEW 21 minutes later
# with nothing changed. A document or window stamped with another root was refused above and never gets
# here.
if ($seven.Contains('level_floor') -and -not $seven.dated_ahead -and $seven.level_floor -lt $CeilingPct -and ($provenance -ne "OK" -or (-not $script:GaveStateDir -and $dx.state -in $dxUntrusted))) {
    $seven.level_floor = $null
}

# A FLOOR AT THE CEILING GRADES THE VERDICT, AND LEAVES THE WINDOW'S STATE AT UNKNOWN. A spent pool with
# an unchanged reading is still CRITICAL, so the exit code and the advice must say so. BELOW THE CEILING
# THE VERDICT STAYS UNKNOWN: the number is only a lower bound, so "commit at your next stop" would grade
# a number nothing fresh backs. Get-DecisionCostRung reads level_floor for itself and hits at its rung
# whatever this says, and the spawn hook prints the number and why. The window stays UNKNOWN, unless its
# history rows project a run-out, because nothing fresh backs a clear, and that is what the gate reads
# below the rung, so this cannot loosen it.
if ($null -ne $seven.level_floor -and $seven.level_floor -ge $CeilingPct) { $overall = "CRITICAL" }

# A READING THIS ROOT MAY NOT TRUST IS UNKNOWN, which is what the exit-code contract promises. The
# diagnosis used to reach the prose only, so a root the script itself called mis-wired still exited 0
# and reported state=OK beside statusline_state=WIRED_ELSEWHERE in one document. An explicit -StateDir
# is exempt: there the operator named the directory, and the root above it need not be wired at all.
if (-not $script:GaveStateDir -and $overall -ne "CRITICAL" -and $dx.state -in $dxUntrusted) {
    $overall = "UNKNOWN"
}

# RULE 3, and the guidance is an ACTION. This repo has already learned that "don't do X" is the wrong
# primitive when automation has X armed -- see docs/WORKTREES.md. "Commit and hand off" is something a
# session can DO; "be careful" is not.
$advice = switch ($overall) {
    "CRITICAL" { "COMMIT NOW and write your handoff. Assume you may be cut off mid-task. Do not start anything you cannot finish or hand over in the time above." }
    "WARN" { "Commit at your next logical stop and keep your handoff current, so a cutoff costs nothing." }
    "UNKNOWN" { "Treat headroom as UNKNOWN, not as fine. Commit at logical stops anyway; that is the behaviour that makes a cutoff survivable regardless of the number." }
    default { "Normal working. Commit at logical stops as usual." }
}

$blindSpot = "NOT MEASURED: the model-scoped weekly bucket (Fable) and the plan tier are absent from the statusLine payload. Opus and Sonnet are NOT gaps -- they have no separate bucket and count against the 7d all-models window above, so Opus work is fully covered here."



if ($Json) {
    [ordered]@{
        state        = $overall
        exit_code    = $rank[$overall]
        seven_day    = $seven
        advice       = $advice
        not_measured = $blindSpot
        provenance   = $provenance
        # ALWAYS PRESENT, null when there is no pending cancellation. An earlier comment here claimed
        # the key was emitted only when dated, which was simply false -- an [ordered] literal emits the
        # key whatever the value, and the test asserts the null. The seven_day key really is absent on
        # the UNAVAILABLE path and is pinned that way; this one is not, and a comment describing a
        # shape the code does not have is worse than no comment.
        cancellation_pending_from = $(if ($avail.state -eq 'PENDING') { $avail.effective_from } else { $null })
        statusline_state = $dx.state
        statusline_line = $dx.line
        statusline_remedy = @($dx.remedy)
        wired_state_dir = $dx.wired_state_dir
        config_root  = $readRoot
        config_root_source = $rootSource
        state_dir    = $StateDir
        roots        = $survey
        published_by = $doc.published_by
        captured_at  = $doc.captured_at
    } | ConvertTo-Json -Depth 6 | Write-Output
    exit $rank[$overall]
}

function Show-Window($o) {
    if ($o.state -eq "UNKNOWN" -and $null -eq $o.used_percentage) {
        Write-Host ("  {0,-14} UNKNOWN -- {1}" -f $o.label, $o.reason) -ForegroundColor DarkGray
        return
    }
    $colour = switch ($o.state) { "CRITICAL" { "Red" } "WARN" { "Yellow" } "UNKNOWN" { "DarkGray" } default { "Green" } }
    $reset = if ($null -ne $o.seconds_to_reset) {
        $m = [long][math]::Floor($o.seconds_to_reset / 60)
        "resets in {0}h{1:00}m" -f [math]::Floor($m / 60), ($m % 60)
    }
    else { "reset unknown" }
    Write-Host ("  {0,-14} {1,5:0.0}%  {2}   [confirmed {3} min ago]" -f $o.label, $o.used_percentage, $reset, $o.reading_age_min) -ForegroundColor $colour
    if ($null -ne $o.rate_pct_per_hr) {
        $proj = if ($null -ne $o.projected_at_reset) { ", ~{0}% by reset" -f $o.projected_at_reset } else { "" }
        Write-Host ("                 {0:+0.0;-0.0;0.0} %/hr{1}" -f $o.rate_pct_per_hr, $proj) -ForegroundColor DarkGray
    }
    if ($o.reason) { Write-Host ("                 {0}" -f $o.reason) -ForegroundColor DarkGray }
}

Write-Host ""
Write-Host "Claude account usage  --  $overall" -ForegroundColor $(switch ($overall) { "CRITICAL" { "Red" } "WARN" { "Yellow" } "UNKNOWN" { "DarkGray" } default { "Green" } })
# WHOSE NUMBERS THESE ARE, ON EVERY RUN. Five roots on this box are five different accounts with five
# separate pools, so a percentage with no root beside it is an unattributed number -- the same shape of
# omission as a percentage with no age.
Write-Host "  config root: $readRoot   (from $rootSource)" -ForegroundColor DarkGray
# THE NUMBERS BELOW ARE REAL AND SPENDABLE, AND THEY HAVE AN END DATE. Said above them, because a
# reader who takes the percentage and stops has taken the half that expires.
if ($avail.state -eq 'PENDING') {
    Write-Host "  CANCELLED, still live until $($avail.effective_from) -- the pool below is real until then, and gone after." -ForegroundColor Magenta
}
# A MIS-WIRE IS PRINTED ABOVE THE NUMBERS, not below them and not only when there are none. If this root
# publishes somewhere else, the percentages under this heading are a leftover, and saying so after the
# reader has already read them is too late to stop the wrong decision.
if ($dx.state -in $dxUntrusted) {
    Write-Host ""
    Write-Host "  WARNING -- the numbers below may be a leftover:" -ForegroundColor Yellow
    Write-Host "  $($dx.line)" -ForegroundColor Yellow
    foreach ($l in $dx.remedy) { Write-Host "  $l" -ForegroundColor DarkGray }
}
# POWERSHELL SOURCE AND NOTHING FRESH (BACKLOG #1459). This state is kept out of $dxUntrusted so a fresh
# reading on a box that does not use bash survives. Without this arm, a stale one fell through both
# warnings and the operator saw no cause and no fix.
elseif ($dx.state -eq "WIRED_POWERSHELL_SOURCE" -and (($seven.state -eq "UNKNOWN" -and -not $seven.rate_refused) -or $seven.reading_age_min -gt $MaxAgeMinutes) -and -not (Test-WindowResetPassed $doc.seven_day)) {
    Write-Host ""
    Write-Host "  WARNING -- this reading has not been confirmed lately, and the wiring may be why:" -ForegroundColor Yellow
    Write-Host "  $($dx.line)" -ForegroundColor Yellow
    foreach ($l in $dx.remedy) { Write-Host "  $l" -ForegroundColor DarkGray }
}
# CORRECTLY WIRED AND STILL NOT FRESH IS ITS OWN FAILURE, and it is the one actually seen on this box:
# every root wired, every collector present, and latest.json frozen for 47 minutes across nine live
# sessions. The mis-wire arm above cannot catch it -- a healthy root reports WIRED_HERE -- so without
# this it falls through to a bare "reading is N min old", which is the line a reader skims past. The
# earlier "-- no live session is publishing" at least signalled that something was wrong; deleting it
# as an unchecked causal claim was right, but it left this case with no signal at all.
#
# EVERY CLAUSE IS BACKED. "wired, and the collector it names exists" is what WIRED_HERE already tested
# (ownership, an extracted -StateDir matching this directory, and Test-Path on the collector). "nothing
# fresh" is the window's state. The three CAUSES are offered as alternatives, never asserted, because
# nothing here can tell them apart.
# NOT FOR A GONE WINDOW: that reading can be seconds old, so neither cause below is in play. Nor for a
# refused rate, which is set only on a fresh reading.
elseif ($dx.state -eq "WIRED_HERE" -and (($seven.state -eq "UNKNOWN" -and -not $seven.rate_refused) -or $seven.reading_age_min -gt $MaxAgeMinutes) -and -not (Test-WindowResetPassed $doc.seven_day)) {
    # THE COLLECTOR CLAUSE IS CONDITIONAL, because WIRED_HERE does not always mean one was checked: a
    # wired command carrying a -StateDir but no recognisable collector assignment yields a null
    # collector path, which skips the Test-Path guard entirely. Asserting it exists would be asserting
    # a check that never ran.
    $collClause = if ($dx.wired_collector) { " and the collector it names exists" } else { "" }
    Write-Host ""
    Write-Host "  WARNING -- this root is wired correctly$collClause," -ForegroundColor Yellow
    Write-Host "  yet this reading has not been confirmed lately. At least these causes, and this cannot tell them apart:" -ForegroundColor Yellow
    Write-Host "    - no session here has called the API for that long, and an idle session's repeat keeps the old age, or" -ForegroundColor DarkGray
    Write-Host "    - no session has STARTED here since it was wired (settings are read at session start), or" -ForegroundColor DarkGray
    Write-Host "    - the statusLine is configured but never runs. It is part of the terminal UI's render" -ForegroundColor DarkGray
    Write-Host "      tree, so check whether your client shows a status bar at all; a line beginning" -ForegroundColor DarkGray
    Write-Host "      'mefor-usage' there means it IS firing and the fault is elsewhere." -ForegroundColor DarkGray
}
Write-Host ""
Show-Window $seven
Write-Host ""
Write-Host "  $advice"
if ($provenance -eq "UNVERIFIED") {
    Write-Host ""
    Write-Host "  provenance: UNVERIFIED -- the publisher recorded no CLAUDE_CONFIG_DIR, so the cross-root guard could not run" -ForegroundColor DarkGray
}
Write-Host ""
Write-Host "  $blindSpot" -ForegroundColor DarkGray
Write-Survey
Write-Host ""
exit $rank[$overall]
