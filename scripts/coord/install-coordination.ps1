# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Install the cross-session coordination hooks so they load in EVERY worktree, not just some.

.DESCRIPTION
    THE PROBLEM THIS FIXES. The coordination banner (session-context.ps1) is wired only in the
    PROJECT settings file, `<worktree>/.claude/settings.json` -- and `/.claude/` is GITIGNORED
    (.gitignore:148), so git cannot deliver it to a new worktree. Worktrees the Claude Code harness
    creates under `.claude/worktrees/` get a copy; worktrees `new.ps1` creates as `<repo>-<name>`
    siblings DO NOT. Measured 2026-07-29: 5 of 9 worktrees had no project settings, and a live VS Code
    session was working in one of them with zero coordination context -- it could not see the other
    four sessions, and they could not see it.

    That is fatal to the whole idea. You cannot force sessions to coordinate when the mechanism does
    not load for half of them, and the half it misses is invisible rather than obviously broken.

    THE FIX: wire the hooks at USER level (~/.claude/settings.json), which is per-machine and loads in
    every worktree regardless of how it was created -- the same place the worktree gate already lives.

    NO INSTALLED COPY. Each hook is a one-line shim that locates the script in a checkout and runs it,
    so there is nothing to go stale: after a `git pull` the hook is current everywhere, immediately.
    This is deliberate -- the worktree gate's installer copies its script, and running it from a stale
    checkout has already silently downgraded the live gate once.

    THE SHIM RESOLVES THE PRIMARY CHECKOUT, not the calling worktree. Coordination is infrastructure
    and must be uniform across sessions. Measured 2026-07-29: a worktree sitting on a branch that
    predated the coordination merge had none of these scripts, so a cwd-resolved shim found nothing
    and exited silently -- that session got no banner and no gate, and nothing reported the absence.
    The primary tracks main, so every session runs the same current code whatever branch it is on.

    WHAT GETS WIRED
      SessionStart                          -> scripts/worktree/session-context.ps1  (who is live, what they build)
      PreToolUse Edit|Write|MultiEdit|Notebook -> scripts/hooks/collision_gate.ps1   (refuse a file a live session is changing)
      Stop                                  -> scripts/hooks/runbook-done-prompt.ps1 (this turn opened a batch PR and ran no --done: block once with the command)
      UserPromptSubmit                      -> scripts/hooks/announce-session.ps1    (tell the peers you exist, and what you intend)
      SessionStart, UserPromptSubmit, Stop  -> scripts/hooks/mail-drain.ps1          (deliver session mail)
      Stop                                  -> scripts/hooks/seat-record.ps1         (record this seat's episode)
      Stop                                  -> scripts/hooks/wiki-write-prompt.ps1   (after real work, ask for one fleet wiki note)
      SessionStart, UserPromptSubmit        -> scripts/hooks/runbook-take-prompt.ps1 (a held batch the runbook reads FREE: give the session the --take command)

    RETIRED, STRIPPED ON EVERY RUN AND NEVER ADDED
      Stop (async rewake)                   -> scripts/hooks/mail-watch.ps1          (the urgent tier's old arming; ADR 0161)

    OPT-IN, INSTALLED ONLY WHEN NAMED WITH -Script mail-watch
      UserPromptSubmit, Stop (async rewake) -> scripts/hooks/mail-watch.ps1          (the urgent mail tier, revived
                                                                                     2026-11-29; its wake
                                                                                     measurement passed the
                                                                                     same day; ADR 0161)
    An INSTALL that does not name them neither adds nor strips them, so a root they were installed on
    keeps them across an ordinary re-install, at the timeout it was installed with. Any -Uninstall whose filters select
    one removes it, named or not: at least a bare -Uninstall, -Only UserPromptSubmit -Uninstall and
    -Only Stop -Uninstall do. They carry their own marker, so the retired Stop row strips only a
    legacy entry.

    Idempotent: re-running replaces our own entries and leaves every other hook untouched.

.EXAMPLE
    pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Status
    pwsh -NoProfile -File scripts\coord\install-coordination.ps1
    pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Uninstall
    pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Script announce-session -Uninstall
    pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Script mail-watch -SettingsPath <one root>\settings.json
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Status,
    [switch]$Uninstall,
    # Settings file(s) to modify. Tests point this at a fixture instead of the real user settings.
    #
    # DEFAULT IS EVERY CONFIG ROOT, NOT JUST ~/.claude, AND THAT CHANGE FIXES A MEASURED HOLE.
    # This script's own rationale used to be that user level "is per-machine and loads in every
    # worktree". That premise is false on a machine with more than one login: a config root owns its
    # OWN settings.json, and a session reads the one belonging to the root it authenticated against.
    # Measured 2026-08-05: five roots existed (~/.claude plus .claude-account-1..4); the coordination
    # hooks were present in ONE of them; MessageFoundry sessions had really run under accounts 1, 2 and
    # 3 (transcript directories under each); and two multi-megabyte transcripts from accounts 1 and 2
    # contained ZERO announce firings. Those sessions ran with no banner, no collision gate and no
    # announce, and nothing reported the absence.
    #
    # This matters most for the surface the mail channel exists to reach: the VS Code extension
    # launches under its own login, and on this host the live VS Code sessions were on account-4 while
    # the Desktop sessions were on the default root. Wiring only ~/.claude would leave the delivery hook
    # absent from exactly the sessions that cannot be reached any other way.
    #
    # scripts/worktree/install-gate.ps1 already loops the roots this way; this is that precedent applied
    # to the coordination hooks.
    [string[]]$SettingsPath,
    # Limit the operation to these events (install, uninstall and -Status alike). `-Only
    # UserPromptSubmit -Uninstall` removes every UserPromptSubmit row (at least announce, the runbook
    # take prompt and the mail drain) WITHOUT disarming the collision gate or the SessionStart banner. To
    # remove the announce row ALONE, the 2am remedy, use `-Script announce-session -Uninstall`.
    [string[]]$Only,
    [string[]]$Except,
    # Limit to the rows whose Script matches. -Only filters by EVENT, and an event can carry more than
    # one row: SessionStart carries BOTH the coordination banner and the mail drain. So
    # `-Only SessionStart` silently installs the banner too, which is a different hook with a different
    # blast radius, and there was no way to ask for one tier of one event.
    #
    # That matters because wiring this channel ONE TIER AT A TIME is the deliberate pattern -- the mail
    # drain went live on Stop alone while SessionStart stayed out, for a measured reason (see
    # docs/SESSION-MAIL.md). A switch that cannot express the thing you are actually doing pushes you
    # toward a hand-edit of the user settings file, which is exactly what this script exists to avoid.
    #
    # Substring match, because the rows carry repo-relative paths and 'mail-drain' is what an operator
    # actually types. It composes with -Only and -Except rather than replacing them.
    [string[]]$Script)

$ErrorActionPreference = "Stop"

# Every config root that should carry the coordination hooks.
#
# THE DISCRIMINATOR IS A REGEX ON THE NAME, NOT A GLOB, AND NOT "HAS A settings.json".
# Measured on this host: `~/.claude-account-2.lock` is a DIRECTORY, not a lock file, and it contains a
# settings.json of its own. A `.claude-account-*` glob adopts it; so does any "looks like a config root
# because it has settings" test. Writing hooks into a stale artifact is invisible until someone wonders
# why a root they never use keeps reappearing. `Get-ClaudeConfigRoots` (session-registry.ps1) filters on
# a `sessions/` subdir instead, which is right for READING a roster but wrong here: a root that exists
# but has not run a session yet has no sessions/ and still needs wiring, because the first session it
# runs is exactly the one that would come up uncoordinated.
function Get-CoordSettingsPaths {
    $home_ = $env:USERPROFILE
    $roots = @(
        Get-ChildItem -LiteralPath $home_ -Directory -Filter ".claude*" -Force -EA SilentlyContinue |
            Where-Object { $_.Name -match '^\.claude$|^\.claude-account-\d+$' } |
            ForEach-Object { $_.FullName }
    )
    if ($roots.Count -eq 0) { $roots = @((Join-Path $home_ ".claude")) }
    return @($roots | ForEach-Object { Join-Path $_ "settings.json" })
}

if (-not $SettingsPath -or $SettingsPath.Count -eq 0) { $SettingsPath = Get-CoordSettingsPaths }

# Marker so we can find and replace exactly our own entries on a re-install, without disturbing hooks
# another tool (or another session) added to the same file.
$MARKER = "mefor-coord"

# A SEPARATE marker for the announce hook, deliberately. Two reasons; the second is the durable one:
#  - Test-IsOurs is a SUBSTRING regex match, so any marker CONTAINING "mefor-coord" (e.g.
#    "mefor-coord-announce") would be stripped by every managed event's loop. "mefor-announce"
#    contains neither string, in either direction.
#  - The blast radii differ. A SessionStart/PreToolUse failure degrades coordination; a
#    UserPromptSubmit failure can block the user's prompt outright. Being able to remove announce
#    (-Script announce-session -Uninstall) without disarming the collision gate or the other
#    UserPromptSubmit rows is worth one literal.
# It is also NOT "mefor-web-announce": the messagefoundry-website repo's live entry sits in this same
# user settings file (verified), and neither string contains the other, so neither installer can
# delete the other's hook.
$ANNOUNCE_MARKER = "mefor-announce"

# A THIRD marker for the async mail drain. Chosen so that NO marker is a substring of another in either
# direction -- Test-IsOurs is a substring match, so "mefor-mail" and a hypothetical "mefor-mail-urgent"
# would strip each other and the second one to be installed would silently delete the first. Check any
# future marker against all three before adding it.
#   mefor-coord / mefor-announce / mefor-mail   -- pairwise non-containing.
$MAIL_MARKER = "mefor-mail"

# A FOURTH marker, for the URGENT mail tier (scripts/hooks/mail-watch.ps1). The comment above names
# "mefor-mail-urgent" as the exact mistake to avoid -- it CONTAINS "mefor-mail", so installing it would
# make Test-IsOurs strip the drain's row and the second installer to run would silently disarm the
# first. "mefor-wake" is contained by none of the other three and contains none of them:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake   -- pairwise non-containing, checked.
$WAKE_MARKER = "mefor-wake"

# A FIFTH marker, for the seat recorder. Same pairwise rule, re-checked rather than assumed:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake / mefor-seat
# No one of the five contains another in either direction, so no installer can strip a sibling's row.
# Its own blast radius is small by design -- a Stop hook that fails records nothing that turn and
# costs the session nothing -- but it is separate so the recorder can be removed
# (-Script seat-record -Uninstall) without disarming the mail drain, which shares the Stop event.
# NOT -Only Stop -Uninstall: that filters by event, so it strips EVERY Stop row, the mail drain's
# consuming Stop row included.
$SEAT_MARKER = "mefor-seat"

# A marker for the runbook done prompt (scripts/hooks/runbook-done-prompt.ps1), deliberately not
# numbered, so a sibling marker added on another branch merges beside it. Same pairwise rule:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake / mefor-seat / mefor-wiki /
#   mefor-batch-done, and mefor-runbook (the take prompt's, on its own branch)
# No one of them contains another in either direction. Separate from the other Stop rows, so the
# prompt can be removed (-Script runbook-done-prompt -Uninstall) and they stay.
$BATCH_DONE_MARKER = "mefor-batch-done"

# A SIXTH marker, for the fleet wiki write prompt (scripts/hooks/wiki-write-prompt.ps1). Same pairwise
# rule, re-checked rather than assumed:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake / mefor-seat / mefor-wiki
# No one of the six contains another in either direction. Separate from mefor-seat, although both sit
# on Stop, so the prompt can be removed (-Script wiki-write-prompt -Uninstall) and the recorder stays.
$WIKI_MARKER = "mefor-wiki"

# A SEVENTH marker, for the runbook take prompt (scripts/hooks/runbook-take-prompt.ps1). Same pairwise
# rule, re-checked rather than assumed:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake / mefor-seat / mefor-wiki / mefor-runbook
# No one of the seven contains another in either direction. Separate, so the prompt can be removed
# (-Script runbook-take-prompt -Uninstall) without touching the other SessionStart and
# UserPromptSubmit rows. It is on no Stop row, so -Only Stop does not reach it.
$RUNBOOK_MARKER = "mefor-runbook"

# An EIGHTH marker, for the urgent mail tier's opt-in rows (the 2026-11-29 revival). Not $WAKE_MARKER:
# the retired Stop row strips every Stop entry carrying "mefor-wake" on every run, so a revived Stop
# row under that marker would be stripped by the run that installs it. Same pairwise rule, re-checked:
#   mefor-coord / mefor-announce / mefor-mail / mefor-wake / mefor-seat / mefor-wiki /
#   mefor-batch-done / mefor-runbook / mefor-urgent
# No one of them contains another in either direction. A legacy Stop entry, which carries
# "mefor-wake" and not this marker, is still stripped by the retired row, so re-installs converge.
$URGENT_MARKER = "mefor-urgent"

# The shim. No installed copy: it locates the script in a checkout and runs it, so a `git pull` updates
# the hook everywhere with nothing to fall stale. Silent and exit-0 outside a repo, because this file is
# user-global and runs in every unrelated project on the machine.
#
# IT RESOLVES THE PRIMARY CHECKOUT, NOT THE CURRENT WORKTREE, and that order matters. Coordination is
# INFRASTRUCTURE and has to be uniform: two sessions running different versions of the collision
# protocol is the drift the shared liveness fence exists to prevent. Measured 2026-07-29: a worktree
# sitting on a branch that predated the coordination merge had none of the scripts, so a cwd-resolved
# shim found nothing and exited silently -- the session got no banner and no gate, and nothing said so.
# The primary tracks main, so every session runs the same current code whatever its own branch is.
# The current worktree is kept only as a fallback, for a layout where the primary is unavailable.
function New-ShimCommand([string]$RelativeScript, [string]$Marker = $MARKER) {
    return (
        "# $Marker`n" +
        '$c = (& git rev-parse --path-format=absolute --git-common-dir 2>$null); ' +
        'if ($LASTEXITCODE -eq 0 -and $c) { ' +
        '$bases = @((Split-Path $c.Trim() -Parent), (& git rev-parse --path-format=absolute --show-toplevel 2>$null)); ' +
        'foreach ($b in $bases) { ' +
        'if (-not $b) { continue } ' +
        "`$s = Join-Path `$b.Trim() '$RelativeScript'; " +
        'if (Test-Path -LiteralPath $s) { & $s; break } } }'
    )
}

# Seconds a wake row's watcher must finish before its hook timeout: pwsh's startup and arming, and a
# drain run that starts just before the wait ends.
$WAKE_WAIT_MARGIN = 300

# The WAKE shim, for the asyncRewake tier. It differs from the shared shim in exactly one way, and that
# one way is the whole reason it is a separate builder: IT PROPAGATES THE SCRIPT'S EXIT CODE.
#
# WHY THAT IS LOAD-BEARING RATHER THAN TIDY. A rewake fires on exit code 2 and ONLY on exit code 2. The
# shared shim ends `& $s; break`, which runs the script and then lets the hook process exit 0 -- so a
# watcher that found mail and exited 2 is reported as a clean no-op and its payload is DISCARDED. The
# failure is completely silent from the session's side: the hook ran, the output was captured, nothing
# arrived. scripts/hooks/mail-watch.ps1 records that this cost a full debug cycle to find, and states
# that the installer is the component responsible for emitting the suffix. This is that emission.
#
# `exit $LASTEXITCODE` sits INSIDE the Test-Path branch, immediately after the call, rather than at the
# end of the command. Outside a repo, or with no checkout carrying the script, nothing ran and there is
# no exit code to forward -- so the fall-through `exit 0` is reached instead. Forwarding an unset or
# stale $LASTEXITCODE from a hook that never ran is how a rewake fires on a session with no mail.
#
# -MaxWait, when above 0, is passed to the script as -MaxWaitSeconds, so the wait is written into the
# settings file beside the timeout it must stay under, and the two cannot drift apart on an installed
# root. The script's own default stays below every timeout a row has ever been installed with, so an
# entry installed before the argument existed keeps the wait it had.
function New-WakeShimCommand([string]$RelativeScript, [string]$Marker = $WAKE_MARKER, [int]$MaxWait = 0) {
    $call = if ($MaxWait -gt 0) { "& `$s -MaxWaitSeconds $MaxWait" } else { '& $s' }
    return (
        "# $Marker`n" +
        '$c = (& git rev-parse --path-format=absolute --git-common-dir 2>$null); ' +
        'if ($LASTEXITCODE -eq 0 -and $c) { ' +
        '$bases = @((Split-Path $c.Trim() -Parent), (& git rev-parse --path-format=absolute --show-toplevel 2>$null)); ' +
        'foreach ($b in $bases) { ' +
        'if (-not $b) { continue } ' +
        "`$s = Join-Path `$b.Trim() '$RelativeScript'; " +
        "if (Test-Path -LiteralPath `$s) { $call; exit `$LASTEXITCODE } } }" + "`n" +
        'exit 0'
    )
}

# The announce shim differs from the shared one in exactly two ways, and it is a SEPARATE builder rather
# than a flag on New-ShimCommand for a mechanical reason: it appends `-CommonDir $c`, and
# session-context.ps1 / collision_gate.ps1 would ERROR on an unexpected parameter.
#
# WHY THE MISSING-SCRIPT NOTICE EXISTS. Every receipt, marker and visible line the hook writes lives
# INSIDE the script -- strictly downstream of the resolution failure that IS the historical bug.
# Measured 2026-08-01 from a worktree: BOTH probe bases returned False for BOTH candidate paths, stdout
# was empty, and nothing was written anywhere. That is byte-identical to a healthy hook with no peers,
# which is how a wired-but-resolving-nothing hook survived for weeks. This notice is the ONE surface
# that still resolves when the script does not.
#
# WHY IT IS GATED ON presence.ps1. This entry is user-global and fires in every unrelated project on the
# machine. The $mf probe means the notice appears ONLY in a checkout that is recognisably MessageFoundry,
# so the mandatory silent-outside-this-repo guarantee survives.
function New-AnnounceShimCommand {
    $notice = "[announce] scripts/hooks/announce-session.ps1 is missing from this checkout -- the announce hook is wired but resolving nothing. See docs/WORKTREES.md, ""Announcing yourself""."
    return (
        "# $ANNOUNCE_MARKER`n" +
        '$c = (& git rev-parse --path-format=absolute --git-common-dir 2>$null); ' +
        'if ($LASTEXITCODE -eq 0 -and $c) { $c = $c.Trim(); ' +
        '$bases = @((Split-Path $c -Parent), (& git rev-parse --path-format=absolute --show-toplevel 2>$null)); ' +
        '$hit = $false; $mf = $false; ' +
        'foreach ($b in $bases) { if (-not $b) { continue } $b = $b.Trim(); ' +
        'if (Test-Path -LiteralPath (Join-Path $b ''scripts/coord/presence.ps1'')) { $mf = $true } ' +
        '$s = Join-Path $b ''scripts/hooks/announce-session.ps1''; ' +
        'if (Test-Path -LiteralPath $s) { & $s -CommonDir $c; $hit = $true; break } } ' +
        'if (-not $hit -and $mf) { Write-Output ' + "'$notice'" + ' } }'
    )
}

# The NOTICE shim, first built for the seat recorder. Deliberately NOT Shim='std', and the reason is the defect this whole layer is built
# to expose. The std shim is Test-Path-then-run: when the script is absent it produces ZERO BYTES and
# exits 0, which is byte-identical to a healthy hook that had nothing to do. install-coordination.ps1
# already records that exact class -- "byte-identical to a healthy hook with no peers, which is how a
# wired-but-resolving-nothing hook survived for weeks".
#
# THAT MATTERS MORE HERE THAN ANYWHERE ELSE. The shim resolves against the PRIMARY checkout's working
# tree, which tracks main and is routinely behind it. Until this commit lands on main, every seat's
# recorder resolves nothing -- and with the std shim the fleet would look quiet and healthy while
# recording nothing at all, in every session, with every settings.json reporting green.
#
# $mf gates the notice on "this is a MessageFoundry checkout": this file is user-global and runs in
# every unrelated project on the machine, and a notice about a missing MEFOR script in someone's
# unrelated repo is noise, not a signal.
#
# The wiki write prompt needs the same shape for the same reason, so one builder serves any row that
# sets Shim = "notice" and carries its own Notice text.
#
# WHY THE NOTICE IS {"systemMessage": ...} JSON AND NOT PLAIN TEXT (BACKLOG #7575). Every row that uses
# this shim is a Stop hook (tests/test_announce_wiring.py pins that). Plain exit-0 stdout reaches context only on SessionStart, UserPromptSubmit
# and a few other events (scripts/hooks/precompact-reprime.ps1 records the list); on Stop it goes to
# the debug log and nobody sees it, so a plain-text notice was as silent as the std shim it replaced.
# systemMessage is a field every hook event accepts and the user is shown; it neither blocks the Stop
# nor adds to context -- the same form install-gate.ps1's fail-open notice uses.
function New-NoticeShimCommand([string]$RelativeScript, [string]$Marker, [string]$Notice) {
    # The JSON sits inside a single-quoted literal, so double any single quote it carries.
    $json = ([ordered]@{ systemMessage = $Notice } | ConvertTo-Json -Compress).Replace("'", "''")
    return (
        "# $Marker`n" +
        '$c = (& git rev-parse --path-format=absolute --git-common-dir 2>$null); ' +
        'if ($LASTEXITCODE -eq 0 -and $c) { $c = $c.Trim(); ' +
        '$bases = @((Split-Path $c -Parent), (& git rev-parse --path-format=absolute --show-toplevel 2>$null)); ' +
        '$hit = $false; $mf = $false; ' +
        'foreach ($b in $bases) { if (-not $b) { continue } $b = $b.Trim(); ' +
        'if (Test-Path -LiteralPath (Join-Path $b ''scripts/coord/presence.ps1'')) { $mf = $true } ' +
        "`$s = Join-Path `$b '$RelativeScript'; " +
        'if (Test-Path -LiteralPath $s) { & $s; $hit = $true; break } } ' +
        'if (-not $hit -and $mf) { Write-Output ' + "'$json'" + ' } }'
    )
}

# Timeout 15 on the announce row is the hook's ONLY time bound -- the peer lookup runs in-process by
# design -- so it must comfortably exceed presence.ps1's MEASURED ~1.0 s while staying short enough that
# a hang is not felt as a hang at prompt submit. UserPromptSubmit takes no matcher.
$WIRING = @(
    @{ Event = "SessionStart"; Matcher = $null; Script = "scripts/worktree/session-context.ps1"; Timeout = 30; Msg = "Session coordination"; Marker = $MARKER; Shim = "std" }
    @{ Event = "PreToolUse"; Matcher = "Edit|Write|MultiEdit|NotebookEdit"; Script = "scripts/hooks/collision_gate.ps1"; Timeout = 20; Msg = "Checking for a colliding session"; Marker = $MARKER; Shim = "std" }
    # The runbook done prompt (owner instruction and owner decision "Stop, block once", 2026-11-28).
    # One check per turn: it blocks the Stop once per batch when this turn opened a batch PR and ran
    # no read_batch.py --done for it, only in an attended session and never while stop_hook_active
    # is set. Timeout 25 sits above the script's own bound on its helper ($HelperTimeoutMs there).
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/runbook-done-prompt.ps1"; Timeout = 25; Msg = "Checking for an unrecorded runbook batch PR"; Marker = $BATCH_DONE_MARKER; Shim = "notice"
        Notice = "[runbook] scripts/hooks/runbook-done-prompt.ps1 is missing from this checkout -- the runbook done prompt is wired but resolving nothing." }
    @{ Event = "UserPromptSubmit"; Matcher = $null; Script = "scripts/hooks/announce-session.ps1"; Timeout = 15; Msg = "Announcing to sessions in this repo"; Marker = $ANNOUNCE_MARKER; Shim = "announce" }
    # The async mail drain, on THREE events and deliberately not on PreToolUse.
    #   SessionStart     -- mail that was waiting before you arrived.
    #   UserPromptSubmit -- mail that landed while the session sat idle at a prompt; without this row it
    #                       was shown only at the end of the next turn. The event is NON-CONSUMING in
    #                       mail-drain.ps1, so the next Stop shows the mail again and consumes it.
    #                       docs/SESSION-MAIL.md, "When mail is shown", holds the measurement and cost.
    #   Stop             -- mail that landed during the turn. The docs are explicit that injecting at
    #                       Stop resumes rather than ends the conversation, so the session can act on it.
    # Measured on this repo's recent transcripts: 19.0 tool calls per turn at the mean. A PreToolUse
    # matcher would pay the ~366ms spawn ~19 times per turn, which is exactly the standing tax that
    # keeps steer-inject opt-in. Stop and UserPromptSubmit each pay one drain per turn.
    @{ Event = "SessionStart"; Matcher = $null; Script = "scripts/hooks/mail-drain.ps1"; Timeout = 20; Msg = "Checking session mail"; Marker = $MAIL_MARKER; Shim = "std" }
    @{ Event = "UserPromptSubmit"; Matcher = $null; Script = "scripts/hooks/mail-drain.ps1"; Timeout = 20; Msg = "Checking session mail"; Marker = $MAIL_MARKER; Shim = "std" }
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/mail-drain.ps1"; Timeout = 20; Msg = "Checking session mail"; Marker = $MAIL_MARKER; Shim = "std" }
    # Stop, not UserPromptSubmit: the recorder is exercised at ACCOUNT-SWITCH frequency (days), so a
    # per-prompt spawn would be a standing tax for a rare path. Timeout 25 covers seat.ps1's git calls
    # -- roughly ten cheap plumbing commands plus a `stash create` -- with room on a loaded box.
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/seat-record.ps1"; Timeout = 25; Msg = "Recording this seat's episode"; Marker = $SEAT_MARKER; Shim = "notice"
        Notice = "[seat] scripts/hooks/seat-record.ps1 is missing from this checkout -- the seat recorder is wired but resolving nothing, so this session is NOT being recorded and a cold start would not see it." }
    # The fleet wiki write prompt. Stop, because the end of a turn is where a lesson has just happened.
    # It blocks the Stop only in an attended session, only after real work, with a cooldown between
    # prompts, and never while stop_hook_active is set. Timeout 25: the script caps its transcript read so it ends well inside that.
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/wiki-write-prompt.ps1"; Timeout = 25; Msg = "Checking for a fleet wiki note"; Marker = $WIKI_MARKER; Shim = "notice"
        Notice = "[wiki] scripts/hooks/wiki-write-prompt.ps1 is missing from this checkout -- the fleet wiki write prompt is wired but resolving nothing." }
    # The runbook take prompt (owner decision 2026-11-27, "Stop hook + Lander"). It never blocks: its
    # only output is additionalContext naming the read_batch.py --take command for a batch this seat's
    # claims hold while the workbook reads FREE or names someone else. On SessionStart and
    # UserPromptSubmit, not Stop, because those are the events whose exit-0 output reaches the model;
    # the script's header says why. Timeout 20 sits above the script's own bound on its openpyxl
    # helper ($HelperTimeoutMs in the script).
    @{ Event = "SessionStart"; Matcher = $null; Script = "scripts/hooks/runbook-take-prompt.ps1"; Timeout = 20; Msg = "Checking the runbook for a held batch"; Marker = $RUNBOOK_MARKER; Shim = "std" }
    @{ Event = "UserPromptSubmit"; Matcher = $null; Script = "scripts/hooks/runbook-take-prompt.ps1"; Timeout = 20; Msg = "Checking the runbook for a held batch"; Marker = $RUNBOOK_MARKER; Shim = "std" }

    # The URGENT tier's OLD arming: mail-watch.ps1, armed at Stop, which is the moment the session goes
    # IDLE. Retired under $WAKE_MARKER; the OptIn rows below are the revival, on UserPromptSubmit and
    # on Stop, under $URGENT_MARKER, so this row still strips a legacy entry and never the revival's.
    #
    # WHY Stop AND NOT SessionStart. The drain above already covers arrival-before-you-got-here. The gap
    # this closes is mail landing while a session sits at a prompt with nobody typing -- measured, the
    # drain's next delivery point is the END of the session's NEXT turn, so mail waits for a human to
    # interact before it is shown. Arming at Stop puts the watcher live exactly across the idle window.
    #
    # THE TWO FLAGS ARE BOTH REQUIRED AND FOR DIFFERENT REASONS. `asyncRewake` is what injects the
    # output on exit 2. `async` must be set ALONGSIDE it rather than relied on as implied: the binary
    # gates backgrounding on `isInteractive || hasStreamingInput`, so in a non-interactive run
    # (claude -p) asyncRewake alone falls through to the SYNCHRONOUS path and this watcher would block
    # the session for its full timeout. Setting async forces the background branch unconditionally.
    #
    # TIMEOUT 1200 AGAINST THE SCRIPT'S DEFAULT 900s WAIT. The script requires its wait to stay
    # comfortably under the hook timeout, because a watcher killed at timeout is indistinguishable from
    # one that found nothing. 300s of headroom, not a round number chosen to look tidy. This row passes
    # no wait, so an entry it left installed runs the script's default, which stays 900s for it.
    #
    # ONE-SHOT, STATED RATHER THAN PAPERED OVER: the rewake belongs to the process Claude Code spawned
    # and is tracked by hook id, so the watcher cannot re-arm itself. Each Stop arms one. After a
    # delivery the session falls back to the drain until its next turn boundary.
    #
    # RETIRED by owner ruling 2026-10-01 (BACKLOG #1215). The 2026-08-06 "NOT WIRED" decision in ADR 0161 stands, and
    # that ADR records why. Retired means: the strip loop below still removes it from every root, -Status
    # still reports it, and the install loop never adds it. KEEP THIS ROW. Strip and -Status walk only
    # $WIRING, so deleting it would leave every copy already installed in place, and unreported.
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/mail-watch.ps1"; Timeout = 1200; Msg = "Watching for urgent mail"; Marker = $WAKE_MARKER; Shim = "wake"; Async = $true; Retired = $true }

    # The urgent tier REVIVED, by owner ruling 2026-11-29 ("Revive it, measure first"; ADR 0161), and
    # armed at BOTH turn boundaries. UserPromptSubmit is the rebuild path docs/SESSION-MAIL.md names. Stop
    # was added by Manager decision d20261129T044846600-500d24, under the owner's ruling of 2026-11-29
    # (Revive it, measure first), because the ruling's purpose is the IDLE
    # window and Stop is where it opens: it re-arms after every turn, a turn started by a wake
    # included, and starts the watch at idle rather than at the prompt. Two arming points do not
    # mean two watchers: the newest watcher for a session wins (mail-watch.ps1), so the Stop watcher
    # stands the prompt's down, and the next prompt's stands the Stop one down. EXCEPT for a session
    # whose id is unmarkable (ConvertTo-SessionKey refuses it): it publishes no claim, so nothing stands
    # down, and arming at both boundaries doubles what such a session accumulates. The async pair and
    # the `exit $LASTEXITCODE` wake shim carry over from the retired row above for the reasons it
    # records.
    #
    # TIMEOUT 14400, AND THE WAIT PASSED WITH IT. At the script's 900s default a session idle longer
    # than 15 minutes has no watcher. Claude Code's docs say it enforces the timeout on an asyncRewake
    # hook but not on an async one (code.claude.com/docs/en/hooks, "Run hooks in the background"). They
    # do not say which rule holds for an entry that sets both, as these do, and they document no
    # maximum, so four hours is a choice: long enough for an idle stretch of hours, short enough that
    # an abandoned session's watcher still ends within about four hours. The shim passes
    # -MaxWaitSeconds as the
    # row's Timeout less $WAKE_WAIT_MARGIN, the headroom the retired row explains, so the pair is
    # written into settings.json together (New-WakeShimCommand). The 14400 is not measured: the wake
    # probe ran under the 1200 rows, and no run has yet held a watcher past 1200s.
    # A clamp below 14400 inside Claude Code would kill watchers silently.
    #
    # WHAT THIS ARMING COSTS. At least: each wake costs an extra model turn, and that turn's Stop drain
    # then re-renders the same mail as it consumes it, because a wake shows and holds rather than
    # consuming; output at Stop re-invokes the model, so that re-render costs a second extra turn
    # (measured 2026-11-29, an open finding in ADR 0161); a hook announce does not wake
    # (announce-session.ps1 marks it with mail.ps1 -NoWake, and mail-watch.ps1 leaves it to the
    # boundary drain, unless it shares a stem with mail the watcher names), so it is not shown
    # mid-turn or in a woken turn before that turn's Stop, and one whose 120-minute TTL ends first
    # is swept unshown, with an expired-unshown receipt;
    # an arrival DURING a turn wakes the running
    # session mid-turn, for mail the turn's own Stop drain would have shown; mail written before a
    # watcher starts is that boundary's drain's, so mail it leaves over its caps waits for the next
    # boundary rather than waking anyone; mail written at or after the watcher starts is an arrival even
    # when that boundary's drain also listed it, so mail landing while the watcher arms may be shown
    # twice, once by the drain and once by a wake (Manager decision d20261129T062131653-5f1d2f,
    # duplicates over loss); an idle stretch longer than the watcher's wait has no watcher after that;
    # and the UserPromptSubmit watcher now lives through a long turn, so an arrival at any point in a
    # turn of up to four hours wakes it mid-turn, where at 900s only the first 15 minutes did. That
    # row keeps the long wait because a turn that is interrupted fires no Stop, and its watcher is then
    # the only one left. A synchronous run of this hook would hold the prompt or the stop, and its
    # exit 2 would block it; the async pair is what is meant to prevent that.
    #
    # STILL OPT-IN, THOUGH THE WAKE MEASUREMENT PASSED. scripts/coord/mail-wake-probe.ps1's procedure
    # passed on 2026-11-29 (ADR 0161 records it): a rewake woke a session idle at a prompt in about 3 s,
    # and again after a woken turn. These rows are still OptIn until a separate change makes them
    # defaults, so a run installs them only when -Script names them (mail-watch), and a run that does
    # not name them leaves an installed copy exactly as it found it, its timeout included: a root
    # installed under the old 1200, whose command passes no wait, keeps the script's 900s default and
    # so a 15-minute window until `-Script mail-watch` runs there again.
    @{ Event = "UserPromptSubmit"; Matcher = $null; Script = "scripts/hooks/mail-watch.ps1"; Timeout = 14400; Msg = "Watching for urgent mail"; Marker = $URGENT_MARKER; Shim = "wake"; Async = $true; OptIn = $true }
    @{ Event = "Stop"; Matcher = $null; Script = "scripts/hooks/mail-watch.ps1"; Timeout = 14400; Msg = "Watching for urgent mail"; Marker = $URGENT_MARKER; Shim = "wake"; Async = $true; OptIn = $true }
)

# The unfiltered table, kept so a filter that matches nothing can tell the operator what DOES exist.
# Naming the real events and scripts turns a dead end into a correction; without it the message can
# only say that nothing matched, which is the same information the exit code already carries.
$WIRING_ALL = $WIRING

# SPLIT ON COMMAS, BECAUSE `pwsh -File` HANDS EVERY ARGUMENT OVER AS A STRING. The documented
# invocation in .EXAMPLE is the -File form, and it binds a multi-value switch as ONE element:
# `-Only PreToolUse,UserPromptSubmit` arrives as the single string "PreToolUse,UserPromptSubmit",
# `-contains` then matches nothing, and the run selected zero rows while reporting success. Measured
# 2026-08-06 -- it printed "No wiring rows selected" and exited 0, which reads as "done". Splitting
# here makes the documented form mean what it looks like it means; passing a real array in-process
# still works, because splitting a single-element array on a character it does not contain is a no-op.
# Only the identifier-shaped switches are split. -SettingsPath is NOT: a Windows path may legally
# contain a comma, and silently cutting one in half would be a worse bug than the one being fixed.
function Split-Csv([string[]]$Values) {
    if (-not $Values) { return @() }
    return @($Values | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
$Only = Split-Csv $Only
$Except = Split-Csv $Except
$Script = Split-Csv $Script

if ($Only) { $WIRING = @($WIRING | Where-Object { $Only -contains $_.Event }) }
if ($Except) { $WIRING = @($WIRING | Where-Object { $Except -notcontains $_.Event }) }
if ($Script) {
    $WIRING = @($WIRING | Where-Object {
            $row = $_
            @($Script | Where-Object { $row.Script -like "*$_*" }).Count -gt 0
        })
}
# NONZERO, NOT exit 0. A filter that matches nothing is a user error -- a misspelled event, a -Script
# that hits no row -- and exiting 0 made it indistinguishable from a successful install. That is the
# silent-no-op shape this script exists to report on rather than commit: the operator sees a clean
# exit and believes the roots were wired. Naming what was asked for is the difference between "there
# was nothing to do" and "you asked for something that does not exist".
if (-not $WIRING) {
    $asked = @()
    if ($Only) { $asked += "-Only $($Only -join ',')" }
    if ($Except) { $asked += "-Except $($Except -join ',')" }
    if ($Script) { $asked += "-Script $($Script -join ',')" }
    Write-Host ""
    Write-Host "NO WIRING ROWS MATCHED $($asked -join ' ') -- nothing was examined and nothing was written." -ForegroundColor Yellow
    Write-Host "  Known events : $((($WIRING_ALL | ForEach-Object { $_.Event }) | Sort-Object -Unique) -join ', ')"
    Write-Host "  Known scripts: $((($WIRING_ALL | ForEach-Object { $_.Script }) | Sort-Object -Unique) -join ', ')"
    Write-Host ""
    exit 2
}

# An OptIn row is NAMED only when a -Script value contains its script's file stem (mail-watch), so a
# broader substring such as `-Script mail`, which also selects the drain, does not opt a root in by
# accident. An install leaves an unnamed OptIn row as found; the header says which runs strip it.
foreach ($w in $WIRING) {
    if ($w.OptIn) {
        $w.Stem = [System.IO.Path]::GetFileNameWithoutExtension($w.Script)
        $w.Named = @($Script | Where-Object { $_ -like "*$($w.Stem)*" }).Count -gt 0
    }
}

function Read-Settings([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [ordered]@{} }
    $raw = Get-Content -LiteralPath $Path -Raw
    if (-not $raw.Trim()) { return [ordered]@{} }
    # Fail loudly rather than overwrite: a settings file we cannot parse is one we must not rewrite,
    # because a bad write silently disables EVERY setting in it.
    return ($raw | ConvertFrom-Json -AsHashtable)
}

function Test-IsOurs([hashtable]$Entry, [string]$Marker = $MARKER) {
    foreach ($h in @($Entry.hooks)) { if ([string]$h.command -match [regex]::Escape($Marker)) { return $true } }
    return $false
}

# --- Status: report EVERY root, and report the ones with nothing as loudly as the ones with something.
# A per-root breakdown is the point. A single aggregated "INSTALLED" is what let a four-root hole sit
# unnoticed: the root you happen to be running under says yes, and nothing asks about the others.
if ($Status) {
    Write-Host ""
    Write-Host "Coordination hooks, as of $([DateTime]::UtcNow.ToString('o'))"
    Write-Host "Roots examined: $($SettingsPath.Count)"
    foreach ($p in $SettingsPath) {
        $s = $null
        try { $s = Read-Settings $p } catch {
            Write-Host ""
            Write-Host "  $p" -ForegroundColor Yellow
            Write-Host "    UNREADABLE -- cannot report on this root: $($_.Exception.Message)" -ForegroundColor Yellow
            continue
        }
        if (-not $s.hooks) { $s.hooks = [ordered]@{} }
        Write-Host ""
        Write-Host "  $p"
        foreach ($w in $WIRING) {
            $ours = @(@($s.hooks[$w.Event]) | Where-Object { $_ -and (Test-IsOurs $_ $w.Marker) })
            if ($w.Retired) {
                # A retired row still installed is the one state here that needs an action, so it says
                # which. Absent is the correct state for it, and says so rather than reading MISSING.
                if ($ours.Count -gt 0) {
                    Write-Host ("    {0,-16} {1,-38} {2}" -f $w.Event, $w.Script, "RETIRED, STILL INSTALLED -- re-run the installer to strip it") -ForegroundColor Yellow
                }
                else {
                    Write-Host ("    {0,-16} {1,-38} {2}" -f $w.Event, $w.Script, "RETIRED, absent (correct)")
                }
                continue
            }
            if ($w.OptIn) {
                # Absent is this row's default, so it never reads MISSING. An install leaves an unnamed
                # opt-in entry as found, timeout included, so an entry whose timeout or command is not the
                # row's says so: for mail-watch that is a root still on the old short window. The timeout
                # is compared and printed as JSON text, so a missing one, a number written as text and
                # any other value print as what they are instead of ending the report. The command is
                # compared too, because it carries the wait: the row's timeout beside an old command is
                # still the old short window.
                $state = if ($ours.Count -gt 0) { "OPT-IN, INSTALLED" } else { "OPT-IN, absent (default; -Script $($w.Stem) installs it)" }
                $want = New-WakeShimCommand $w.Script $w.Marker ($w.Timeout - $WAKE_WAIT_MARGIN)
                $stale = @(foreach ($h in @($ours | ForEach-Object { @($_.hooks) })) {
                        if (-not $h -or [string]$h.command -notmatch [regex]::Escape($w.Marker)) { continue }
                        $t = if ($null -eq $h.timeout) { 'none' } else { ConvertTo-Json -InputObject $h.timeout -Compress -WarningAction SilentlyContinue }
                        if ($t -cne "$($w.Timeout)") { "timeout $t against the row's $($w.Timeout)" }
                        elseif ([string]$h.command -cne $want) { "its command is not the row's, so it may pass another wait" }
                    })
                if ($stale.Count -gt 0) { $state = "OPT-IN, INSTALLED, STALE ($($stale -join ', '); -Script $($w.Stem) updates it)" }
                Write-Host ("    {0,-16} {1,-38} {2}" -f $w.Event, $w.Script, $state)
                continue
            }
            $state = if ($ours.Count -gt 0) { "INSTALLED" } else { "MISSING" }
            Write-Host ("    {0,-16} {1,-38} {2}" -f $w.Event, $w.Script, $state)
        }
    }
    Write-Host ""
    exit 0
}

# --- Install / uninstall, once per root ----------------------------------------------------------
# One root failing must not stop the others. A throw part-way through used to leave the machine in a
# state nobody wrote down: some roots wired, some not, and no record of which.
$failed = @()
foreach ($path in $SettingsPath) {
    try {
        $settings = Read-Settings $path
        if (-not $settings.hooks) { $settings.hooks = [ordered]@{} }

        # Strip our entries first -- this is both the uninstall path and the idempotency of re-install.
        foreach ($w in $WIRING) {
            # An unnamed OptIn row is left as found, so an ordinary re-install keeps a measurement's copy.
            if ($w.OptIn -and -not $w.Named -and -not $Uninstall) { continue }
            if ($settings.hooks[$w.Event]) {
                $kept = @(@($settings.hooks[$w.Event]) | Where-Object { $_ -and -not (Test-IsOurs $_ $w.Marker) })
                if ($kept.Count -gt 0) { $settings.hooks[$w.Event] = $kept } else { $settings.hooks.Remove($w.Event) }
            }
        }

        if (-not $Uninstall) {
            foreach ($w in $WIRING) {
                # A retired row was stripped above with the rest and is never added back.
                if ($w.Retired) { continue }
                if ($w.OptIn -and -not $w.Named) { continue }
                $entry = [ordered]@{}
                if ($w.Matcher) { $entry.matcher = $w.Matcher }
                $entry.hooks = @(
                    [ordered]@{
                        type          = "command"
                        command       = $(
                            switch ($w.Shim) {
                                "announce" { New-AnnounceShimCommand }
                                "notice" { New-NoticeShimCommand $w.Script $w.Marker $w.Notice }
                                "wake" {
                                    $wait = if ($w.OptIn) { $w.Timeout - $WAKE_WAIT_MARGIN } else { 0 }
                                    # A wait of 0 or less would drop the argument and run the script's
                                    # default past this row's own timeout, so refuse the row instead.
                                    if ($w.OptIn -and $wait -le 0) { throw "install-coordination: $($w.Event) $($w.Script) has Timeout $($w.Timeout), not above the $WAKE_WAIT_MARGIN s wake margin; nothing was written." }
                                    New-WakeShimCommand $w.Script $w.Marker $wait
                                }
                                default { New-ShimCommand $w.Script $w.Marker }
                            }
                        )
                        shell         = "powershell"
                        timeout       = $w.Timeout
                        statusMessage = $w.Msg
                    }
                )
                # The async/rewake pair is emitted ONLY for rows that ask for it, so every existing row
                # keeps its exact previous shape and a re-install is a no-op for them. Adding the keys
                # unconditionally would rewrite four hooks that have no business being backgrounded --
                # a PreToolUse gate that returns asynchronously is a gate that does not gate.
                if ($w.Async) {
                    $entry.hooks[0].async = $true
                    $entry.hooks[0].asyncRewake = $true
                }
                $existing = @($settings.hooks[$w.Event])
                $settings.hooks[$w.Event] = @($existing | Where-Object { $_ }) + @($entry)
            }
        }

        $backup = "$path.bak-coord"
        if ($PSCmdlet.ShouldProcess($path, $(if ($Uninstall) { "remove coordination hooks" } else { "install coordination hooks" }))) {
            if (Test-Path -LiteralPath $path) { Copy-Item -LiteralPath $path -Destination $backup -Force }
            $json = $settings | ConvertTo-Json -Depth 12
            # Validate what we are about to write BEFORE replacing the file. A malformed settings.json
            # does not error at startup -- it silently disables every setting in it, which is the worst
            # failure mode here, and it is worst of all in a root we cannot test by starting a session.
            try { $null = $json | ConvertFrom-Json } catch { throw "generated settings JSON is invalid: $_" }
            Set-Content -LiteralPath $path -Value $json -Encoding UTF8
            Write-Host ("  {0}  {1}" -f $(if ($Uninstall) { "REMOVED " } else { "INSTALLED" }), $path)
        }
    }
    catch {
        $failed += [pscustomobject]@{ Path = $path; Error = $_.Exception.Message }
        Write-Host ("  FAILED    {0}  -- {1}" -f $path, $_.Exception.Message) -ForegroundColor Red
    }
}

Write-Host ""
Write-Host ("Roots examined: {0}   succeeded: {1}   failed: {2}   as of {3}" -f `
        $SettingsPath.Count, ($SettingsPath.Count - $failed.Count), $failed.Count, [DateTime]::UtcNow.ToString('o'))
if (-not $Uninstall) {
    foreach ($w in $WIRING) {
        if ($w.Retired) { Write-Host ("  {0,-16} -> {1}   RETIRED: stripped, not installed" -f $w.Event, $w.Script) }
        elseif ($w.OptIn -and -not $w.Named) { Write-Host ("  {0,-16} -> {1}   OPT-IN: left as found; -Script {2} installs it" -f $w.Event, $w.Script, $w.Stem) }
        elseif ($w.OptIn) { Write-Host ("  {0,-16} -> {1}   OPT-IN: installed" -f $w.Event, $w.Script) }
        else { Write-Host ("  {0,-16} -> {1}" -f $w.Event, $w.Script) }
    }
    Write-Host ""
    Write-Host "  Takes effect in NEWLY STARTED sessions; existing ones keep the config they booted with."
    Write-Host "  A root listed above is a root whose settings FILE now carries the entry. That is not the"
    Write-Host "  same as a hook that FIRED -- confirm with a session started under that login."
}
Write-Host ""
if ($failed.Count -gt 0) { exit 1 }
