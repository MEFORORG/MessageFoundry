# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Hook (asyncRewake): wake this session the moment mail arrives, instead of at the next turn boundary.

.DESCRIPTION
    The URGENT tier. scripts/hooks/mail-drain.ps1 delivers at SessionStart, UserPromptSubmit and Stop, which is the right
    default and costs one process per turn. This delivers MID-TURN, on the SENDER's clock, for the case
    where waiting for the recipient to finish what it is doing is the whole problem.

    HOW IT WORKS, AND THIS IS A MEASURED MECHANISM, NOT AN INFERRED ONE.
    Claude Code's command-hook schema carries `asyncRewake`: "If true, hook runs in background and wakes
    the model on exit code 2 (blocking error). Implies async." On exit 2 the hook's output is injected
    into the RUNNING session as a system reminder. Verified end-to-end on 2026-08-05 against v2.1.221:
    a probe hook armed at SessionStart, exiting 2 after two seconds, produced the token in the
    assistant's own output and a post_turn_summary reading "<token> arrived; processing". So the model
    genuinely receives it mid-turn.

    THE TRAP THAT MAKES THIS SILENTLY NOT WORK, AND IT COST A FULL DEBUG CYCLE TO FIND.
    The rewake fires on exit code 2 and ONLY on exit code 2. When the hook command is a nested
    PowerShell invocation, the outer shell does NOT propagate the inner script's exit code -- it reports
    1. Measured: the identical probe reported `exit_code: 1, outcome: error` and the payload was logged
    as a hook error and DISCARDED, versus `exit_code: 2` and a real injection once the command appended
    `; exit $LASTEXITCODE`. The failure is completely silent from the session's side: the hook ran, the
    output was captured, nothing arrived. THE INSTALLER MUST EMIT THAT SUFFIX -- see
    scripts/coord/install-coordination.ps1.

    ALSO SET `async: true` ALONGSIDE `asyncRewake: true`. The "implies async" claim is conditional. The
    binary gates backgrounding on `isInteractive || hasStreamingInput`, so in a NON-interactive run
    (claude -p) `asyncRewake` alone falls through to the synchronous path and this script would block
    the session for its full timeout. Setting `async` forces the background branch unconditionally while
    still carrying the rewake fields.

    IT IS ONE-SHOT, AND THAT IS A REAL LIMITATION, STATED RATHER THAN PAPERED OVER.
    The rewake belongs to the process CLAUDE CODE ITSELF SPAWNED and is tracking by hook id. A watcher
    that re-spawned itself would produce a grandchild whose exit code no one is listening to, so
    self-re-arming does not work and is not attempted. After one delivery this watcher is done, and the
    session falls back to the default drain until the next arming event. Re-arming is
    therefore a hook's job, not this script's.

    IT DOES NOT DUPLICATE THE DRAIN. It waits for mail, then runs mail-drain.ps1 in its wake mode
    (-Wake), which renders, writes the delivery and marks what it showed, and exits 2 when it wrote
    one. One definition of render-and-receipt, not two -- if this rendered its own copy, the two
    would drift and the copy that drifts is the one nobody tests.

    WHAT IT WAITS FOR IS "MAIL THIS SESSION HAS NOT BEEN SHOWN", NOT "A NON-EMPTY INBOX". Those were the
    same condition until the drain stopped consuming at SessionStart. Now a shown message STAYS in the
    inbox until the session's turn boundary, so a non-empty inbox is the steady state and the old test
    fired on it repeatedly -- a blocking mid-turn rewake carrying "Nothing is being shown to you". The
    shown-marker under box/<key>/shown/ is what distinguishes them, and reading it is not rendering:
    delivery still happens in exactly one place.

    AN ANNOUNCE DOES NOT WAKE A SESSION. announce-session.ps1 sends its mail with mail.ps1 -NoWake,
    and a broadcast so marked is left out of what the watcher acts on and waits in the inbox for the
    boundary drain, unless it shares a stem with mail the watcher names (see the block above the
    poll loop). On 2026-11-29 announces woke an idle session, at one or two turns each (ADR 0161,
    MEASURED note). The mark decides, never the body, so no text makes this filter hold a message
    back. The block above the poll loop says exactly what counts.

    INSTALLED, IT WAITS FOR UP TO ABOUT FOUR HOURS, NOT MINUTES: the installer's opt-in rows pass
    -MaxWaitSeconds beside their hook timeout. No run has yet shown a watcher living past 1200 s. The
    MaxWaitSeconds comment says why the default is shorter. A long-lived watcher is an idle pwsh
    process, held to one per session id by the newest-watcher-wins claim below; an unmarkable session
    id has no claim, so its wait is capped (see the claim block). It stops when the process that
    started it ends, and it leaves the folder it started in, so that folder can be deleted (see the
    two blocks just above the poll loop). The measured cost is in ADR 0161.

    NEWEST WATCHER WINS, AND THE CLAIM FILE IS NEVER DELETED. Each watcher publishes a token to
    mefor-coord/mail/watch/<sessionKey>.owner and stands itself down once that file names someone else,
    so a session holds one watcher rather than one per turn. See the block around that write for the
    measurement and for why the guard's failure direction is inverted relative to the rest of this file.

    Cleaning the file up on exit is the obvious next thought and it is WRONG. By the time a watcher
    exits, the token in that file is usually the NEWER watcher's -- deleting it would release a claim
    this process does not hold, and the winner would then see no file and keep running while the turn
    after it starts a third. A check-then-delete cannot close that race either, it only narrows it.
    Stale claims are self-healing and cost one small file per session: the next arming overwrites it,
    and a token naming a dead process stands nobody down, because every watcher compares against its
    OWN token and never asks whether the named process is alive.

    FAIL OPEN. Any error exits 0, which means "no rewake" and costs nothing. The one deliberate
    exception is the stand-down check, whose header says why.
#>
[CmdletBinding()]
param(
    # How long to wait for mail before giving up quietly. Must stay comfortably under the hook's
    # configured timeout: a watcher killed at timeout is indistinguishable from one that found nothing.
    # Claude Code's docs say it enforces that timeout on an asyncRewake hook but not on an async one
    # (code.claude.com/docs/en/hooks, "Run hooks in the background"). They do not say which rule holds
    # for an entry that sets both, as the installer's does, so the wait must fit the timeout.
    #
    # THE INSTALLER PASSES THE REAL WAIT; THIS DEFAULT IS ONLY THE FALLBACK. At 900 s a session idle
    # past 15 minutes has no watcher, so install-coordination.ps1's opt-in rows pass
    # -MaxWaitSeconds as their hook timeout less a margin,
    # written into the settings file beside that timeout. The default stays under every timeout a row
    # has ever been installed with (1200 s), because an entry installed before the argument existed
    # runs this default under its old timeout until the installer runs there again.
    [int]$MaxWaitSeconds = 900,
    # The cap on the wait for a session whose id is unmarkable; the claim block says why.
    [int]$UnmarkableMaxWaitSeconds = 900,
    # How often an idle watcher looks. Measured 2026-11-29 against a fixture box, paired runs: an
    # idle watcher at 5 s used MORE CPU than at 3 s, for the old loop and the new alike, so 3 s stays.
    # The mechanism is unmeasured. ADR 0161's MEASURED note has the numbers.
    [int]$PollSeconds = 3,
    # How soon an unchanged set of pending files that the drain just showed nothing from is offered to
    # it again. A changed or new file is offered at the next poll.
    [int]$RetrySeconds = 30
)

$ErrorActionPreference = 'SilentlyContinue'

# The wake delivery file's name shape, in the session's box: <prefix><32 hex><suffix>.
$WAKE_OUT_PREFIX = 'wake-out-'
$WAKE_OUT_SUFFIX = '.tmp'

# This watcher's own start time, the cutoff the arm-time snapshot below uses. The PROCESS start, not
# the moment this line runs, so the window it opens includes pwsh's own startup: an earlier cutoff
# can only turn a skip into a duplicate, never an arrival into a skip. Where the process start cannot
# be read, the fallback is set 10 s early, so it too errs toward a duplicate; pwsh's own startup is
# well under that (~267 ms bare, mail-drain.ps1's PreToolUse paragraph).
$startUtc = [DateTime]::UtcNow.AddSeconds(-10)
try { $startUtc = [System.Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime() } catch { }

try {
    # THE BOX IS KEYED EXACTLY AS THE DRAIN KEYS IT: on the worktree the session STARTED in, read from
    # its pin by the one helper both hooks use (scripts/hooks/_hookinput.ps1), never on the payload's
    # `cwd` as it stands. After EnterWorktree or a `cd` that `cwd` names another worktree, whose box is
    # another session's mail; a watcher keyed there would wake this session with nothing the drain
    # will show it but the moved-box notice. Read-only, as the drain reads it, and the same input
    # reader, so a non-ASCII path decodes identically. A Reason means the drain will read no box, so
    # there is nothing to watch.
    $hookInput = Join-Path $PSScriptRoot '_hookinput.ps1'
    if (-not (Test-Path -LiteralPath $hookInput -PathType Leaf)) { exit 0 }
    . $hookInput
    $stdinRaw = Read-CcxHookInput
    $session = Resolve-CcxHookSession -Text $stdinRaw -ReadOnly -AllowOutside
    if ($session.Reason) {
        try { [Console]::Error.WriteLine("mail-watch: not watching, the drain would read no box: $($session.Reason)") } catch { }
        exit 0
    }
    $hook = $session.Payload
    if (-not $hook) { exit 0 }

    $cwd = if ($session.Dir) { [string]$session.Dir } else { (Get-Location).Path }

    $common = & git -C $cwd rev-parse --path-format=absolute --git-common-dir 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $common) { exit 0 }
    # mail/ is a SHARED kind, so the queue watched is coord-root.ps1's answer, the same one the drain
    # and the sender use (docs/COORD-SHARED-ROOT.md). A root that does not answer is "no rewake": one
    # line on stderr and exit 0, never a hang and never a watch on the local copy, which mail from the
    # other PC never reaches. The resolver's probe is bounded and its DOWN verdict is cached, so a dead
    # share costs this arming one short timeout at most.
    # A missing resolver is the same skip as a dead root: never a watch on a local copy of a shared kind.
    $coordRootLib = Join-Path $PSScriptRoot '..\coord\coord-root.ps1'
    $mr = @{ Path = $null; Error = "$coordRootLib is missing" }
    if (Test-Path -LiteralPath $coordRootLib -PathType Leaf) {
        . $coordRootLib
        $mr = Resolve-CoordDir -From $cwd -Kind 'mail' -LocalRoot (Join-Path $common.Trim() 'mefor-coord')
    }
    if ($mr.Error) {
        try { [Console]::Error.WriteLine("mail-watch: not watching, the shared mail root did not resolve: $($mr.Error)") } catch { }
        exit 0
    }
    $root = $mr.Path

    # mail-claim.ps1 dot-sources mail-key.ps1, so this takes both halves of the contract at once and
    # cannot end up holding only the box key. What is needed from it is the SHOWN-MARKER name shape.
    . "$PSScriptRoot\..\coord\mail-claim.ps1"
    # The drain's box: a subdirectory cwd is raised to its worktree root (BACKLOG #7581).
    $boxPath = Resolve-BoxPath -Path $cwd
    $key = ConvertTo-BoxKey -Path $boxPath
    $boxDir = Join-Path $root "box/$key"
    $inboxDir = Join-Path $boxDir 'inbox'
    # Mail queued under an older key (the path-only key, or a subdirectory's own key before #7581) is
    # moved into this box each pass, by the same function the drain uses, so the pending test below
    # sees it under the one box the drain will read.
    $oldKeys = Get-BoxReadKeys -Path $cwd -Resolved $boxPath
    $shownDir = Join-Path $boxDir 'shown'
    # A wake's delivery file (see the drain call below) lives in this box, at its top level, which no
    # sweep or listing reads: they enumerate the box's named subdirectories. One a killed watcher left
    # holds a rendered body, so each arming removes this box's that are over an hour old. A live one
    # lasts one drain run, a few seconds, so an hour cannot reach another watcher's file in use.
    try {
        $staleCut = [DateTime]::UtcNow.AddHours(-1)
        foreach ($wf in @(Get-ChildItem -LiteralPath $boxDir -Filter "$WAKE_OUT_PREFIX*$WAKE_OUT_SUFFIX" -File -EA SilentlyContinue)) {
            if ($wf.LastWriteTimeUtc -lt $staleCut) { Remove-Item -LiteralPath $wf.FullName -Force -EA SilentlyContinue }
        }
    }
    catch { }
    # Validated before any path is built from it, exactly as the drain does; $null means UNMARKABLE.
    $sessionKey = ConvertTo-SessionKey -SessionId ([string]$hook.session_id)
    # An UNMARKABLE session publishes no claim below, so nothing stands its watchers down and they pile
    # up at both turn boundaries for their whole wait. At hours, that is hundreds of processes for a
    # session that turns every minute, so such a session keeps the old short wait.
    if (-not $sessionKey) { $MaxWaitSeconds = [Math]::Min($MaxWaitSeconds, $UnmarkableMaxWaitSeconds) }

    # --- NEWEST WATCHER WINS -----------------------------------------------------------------------
    # This hook arms at every turn boundary -- at UserPromptSubmit and at Stop since the 2026-11-29
    # revival, at Stop alone before its 2026-10-01 retirement -- and then polls for MaxWaitSeconds. With
    # no guard a session that takes turns faster than MaxWaitSeconds ACCUMULATES watchers, each holding
    # a process for its full deadline. Measured 2026-09-18, when the deadline was 900s: 15 alive across
    # 7 sessions, two sessions holding 5 each, ~1.9 GB resident. Nothing was stuck -- the oldest was
    # 902s against the 900s deadline, so every one of them exited on time. The population was bounded
    # and the ceiling was simply MaxWaitSeconds / turn_interval, which for a fast session was 15 on its
    # own then, and at the 4-hour deadline would be over 200. This guard is what keeps it at one.
    #
    # They are not merely redundant, they are answering a question that has already been settled: this
    # watcher exists to wake an IDLE session, and the arrival of a newer watcher is proof the session
    # reached a later turn boundary, so the state the older one was armed for has ended. Every watcher
    # but the newest is polling on behalf of it. Arming at both boundaries therefore still leaves one
    # watcher per session: the Stop watcher stands the prompt's down, and the next prompt's stands the
    # Stop one down. Except for an UNMARKABLE session id, which publishes no claim below, so nothing
    # stands its watchers down and both armings accumulate. Each of those watchers also wakes the
    # session on the same arrival, since such a session records no marks, so one message can cost as
    # many rewakes as there are live watchers.
    #
    # So each watcher publishes a token and stands down when it stops being the published one. NOTHING
    # KILLS ANYTHING -- an older watcher notices and exits itself, within one PollSeconds. A hook that
    # terminated its siblings by PID would be a far worse thing to ship into a fleet than the stacking.
    $ownerFile = $null
    $myToken = "$PID $([guid]::NewGuid())"
    if ($sessionKey) {
        # Keyed by SESSION, never by box: two sessions can share a worktree, and a box-keyed claim
        # would have them evict each other -- trading a bounded process count for lost wakes.
        $watchDir = Join-Path $root 'watch'
        [System.IO.Directory]::CreateDirectory($watchDir) | Out-Null
        $ownerFile = Join-Path $watchDir "$sessionKey.owner"
        [System.IO.File]::WriteAllText($ownerFile, $myToken)
    }

    # --- ARMED AT A TURN BOUNDARY: WHAT IS ALREADY HERE IS THAT DRAIN'S, NOT MINE ------------------
    # Since the 2026-11-29 revival the installer arms this watcher on UserPromptSubmit and on Stop, where
    # it starts beside that event's own drain. Mail already in the inbox at arm time is that drain's to
    # show (and at Stop, to consume), and
    # the drain writes its shown-markers only after it emits, a step whose time grows on a shared root.
    # So a watcher that tested shown-markers alone would race it and could spend its one shot, mid-turn,
    # on mail the prompt is already showing. Instead a file present at arm time is skipped, and only
    # an ARRIVAL wakes the session. A timed sleep would only narrow that race, never close it. The cost:
    # a skipped file that this boundary's drain does not show (over its caps, say) waits for the next
    # boundary's drain rather than waking the session.
    #
    # DUPLICATES OVER LOSS AT THE CUTOFF (Manager decision d20261129T062131653-5f1d2f). Mail can land
    # while this watcher is arming, after the boundary's drain listed the inbox but before this
    # snapshot did. Skipping it would leave it to the NEXT boundary, which for an idle session may be
    # never. So a file is skipped only if its LastWriteTimeUtc is BEFORE this watcher's own start
    # ($startUtc). A file written at or after that time is an arrival, even when the boundary's drain
    # listed it too, so mail landing during arming may be shown twice.
    #
    # A WRITE TIME IS NOT AN ARRIVAL TIME, so the skip holds only while the write time is the one the
    # snapshot recorded: a file rewritten or touched after arm time is watched again. mail.ps1 writes a
    # message under tmp/ and then moves it in, and a move keeps the write time, so it sets the write
    # time again once the file is in the inbox. A send moved in during arming but touched after the
    # snapshot is then an arrival. What this still does not cover, at least: a send that lands after
    # the boundary drain's listing but before this process started, which needs that drain, started by
    # the same event, to get through its own startup and list the inbox before this process exists;
    # a write time stamped by a clock behind this PC's, as on a shared root
    # (docs/COORD-SHARED-ROOT.md); and mail Move-LegacyInbox moves in from an older key, which keeps
    # its old write time. Each of those waits for the next boundary.
    #
    # The drain runs in WAKE MODE (mail-drain.ps1, -Wake): it consumes nothing whatever the event, shows
    # only the arrivals named to it, writes the delivery itself, and marks only what that delivery
    # rendered, after it went out. So a wake that fails before its output leaves the mail unmarked for
    # the next UserPromptSubmit drain, and its frame says it is a wake rather than a prompt's drain.
    $armEvent = [string]$hook.hook_event_name
    # Files this watcher does not watch: those the wake drain declined as not this session's (see the
    # drain call below), by name; and those written before it started, by name AND write time.
    $skip = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $armSkip = [System.Collections.Generic.Dictionary[string, long]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # The pending set's signature: a new or rewritten file changes it.
    $signature = { param($files) ($files | ForEach-Object { "$($_.Name)|$($_.LastWriteTimeUtc.Ticks)|$($_.Length)" }) -join '/' }
    # The pending set the last fruitless drain run was asked about, and when it may be asked again.
    $lastAsked = ''
    $nextAsk = [DateTime]::MinValue
    if ($armEvent -in @('UserPromptSubmit', 'Stop')) {
        foreach ($oldKey in $oldKeys) { Move-LegacyInbox -Root $root -Key $key -LegacyKey $oldKey }
        if (Test-Path -LiteralPath $inboxDir) {
            foreach ($f in @(Get-ChildItem -LiteralPath $inboxDir -Filter *.json -File -EA SilentlyContinue)) {
                if ($f.LastWriteTimeUtc -lt $startUtc) { $armSkip[$f.Name] = $f.LastWriteTimeUtc.Ticks }
            }
        }
    }

    # --- AN ANNOUNCE NEVER WAKES A SESSION ------------------------------------------------------------
    # announce-session.ps1 mails the peers the session tools cannot reach. An announce is worth reading
    # at the next turn, not worth a turn of its own (ADR 0161, MEASURED note), so it is left out of what
    # this watcher acts on and stays in the inbox for the boundary drain -- which shows it if it is
    # still live then. The hook gives an announce a 120-minute TTL because a stale one is worth
    # nothing, so across a longer idle stretch the drain sweeps it to expired/ unshown instead. A wake
    # shows only the mail the watcher named, so in a woken turn a waiting announce is not shown before
    # that turn's Stop, unless it shares a stem with mail the watcher names (see below).
    #
    # THE TEST IS THE SENDER'S MARK, NEVER THE BODY. announce-session.ps1 passes mail.ps1 -NoWake, which
    # writes `noWake` true on a broadcast and refuses any other kind. Here a file is left out only when
    # it is one JSON object whose kind is the string broadcast, in any letter case, and whose noWake is
    # the JSON value true. Matching the announce's text instead cannot tell the hook's message from one
    # typed in the same shape, so it can hold back urgent words. A broadcast sent without -NoWake is
    # never left out, whatever it says, and neither is an announce from a checkout older than the mark.
    # A file over $NO_WAKE_MAX_BYTES is not left out, and is not read; no announce is that long
    # (mail.ps1 caps a body well under it), so reading it could only cost memory.
    #
    # A FILE THIS FILTER CANNOT READ OR PARSE IS NOT LEFT OUT. It is named to the drain, as it was
    # before this filter existed, and the session wakes only if the drain then shows something.
    #
    # A LEFT-OUT FILE THAT SHARES A STEM WITH MAIL THIS WATCHER NAMES IS NAMED TOO. The drain keeps the
    # first file of a stem, named or not, and drops the rest as duplicates, so a left-out file that
    # sorts first would otherwise make the drain drop the mail it shares a stem with, and nothing would
    # wake. Named, it is shown in that mail's place, as it was before this filter existed. Anyone who
    # can write the box can also write the mark, and with this the cost of that is only that their own
    # file waits for the boundary drain, where all mail waited before this tier existed.
    #
    # Each file is read once per write: the verdict is cached on name, write time and length, the same
    # triple the pending signature uses, so a rewritten file is read again. The cache is cleared when
    # it grows past a bound rather than pruned, since a cleared entry costs only one more read.
    $NO_WAKE_MAX_BYTES = 8192
    $noWakeSeen = [System.Collections.Generic.Dictionary[string, bool]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $isNoWake = {
        param($file, [string]$ck)
        $verdict = $false
        try {
            if ($file.Length -le $NO_WAKE_MAX_BYTES) {
                # -NoEnumerate, or a one-element array would unwrap into the object inside it.
                $m = Read-CoordText $file.FullName | ConvertFrom-Json -NoEnumerate -EA Stop
                $verdict = ($m -is [System.Management.Automation.PSCustomObject]) -and
                    ($m.noWake -is [bool]) -and $m.noWake -and ($m.kind -is [string]) -and
                    [string]::Equals($m.kind, 'broadcast', [StringComparison]::OrdinalIgnoreCase)
            }
        }
        catch { $verdict = $false }
        if ($noWakeSeen.Count -ge 1000) { $noWakeSeen.Clear() }
        $noWakeSeen[$ck] = $verdict
        return $verdict
    }

    # --- STOP WHEN THE PROCESS THAT STARTED THIS ONE ENDS -----------------------------------------------
    # A child can outlive the process that started it. A wake is this process's exit code, which that
    # process reads, so once it has ended a wake reaches nobody -- but the drain would still mark the
    # mail shown and write a receipt saying so. So the watcher stops at its first pass after that
    # process ends (tests/test_session_mail_watch_announce.py checks this with a fixture parent).
    #
    # ONLY A CLEAR YES STOPS IT. A parent that cannot be found or read leaves the watch running, as
    # before. What this does not see, at least: a session end where Claude Code starts the hook through
    # another process that outlives it, and /clear, if that keeps the same process. A parent that ends
    # after a pass's check and before that pass's drain still gets its mail marked.
    $parent = $null
    try { $parent = (Get-Process -Id $PID -EA Stop).Parent } catch { }

    # --- LEAVE THE STARTING FOLDER ----------------------------------------------------------------------
    # Windows will not delete a folder that is a live process's current directory, so a watcher would
    # block deleting that folder, usually its worktree, for its whole wait. $PSHOME holds the pwsh
    # this process runs, so it exists and is not a worktree. This is set here, once every path above
    # is resolved. It moves the process directory and NOT PowerShell's location, which is what a child
    # process starts in, so the drain still starts where this hook did and answers for the same box.
    try { [System.IO.Directory]::SetCurrentDirectory($PSHOME) } catch { }

    $deadline = [DateTime]::UtcNow.AddSeconds($MaxWaitSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        # The OFF switch is checked every pass, not once at arm time: it exists to reach sessions that
        # are ALREADY running, and a watcher armed an hour ago is exactly such a session.
        if (Test-Path -LiteralPath (Join-Path $root 'OFF')) { exit 0 }

        # The process that started this one has ended; the block above the loop says why that stops it.
        $ended = $false
        if ($parent) { try { $ended = $parent.HasExited -eq $true } catch { } }
        if ($ended) { exit 0 }

        # Stand down if a newer watcher has claimed this session. Checked every pass for the same
        # reason the OFF switch is: the event that makes this watcher pointless happens long after it
        # was armed.
        #
        # THE FAILURE DIRECTION IS DELIBERATE AND IT IS NOT THIS FILE'S USUAL ONE. Everywhere else here
        # an error exits 0, because a missed rewake costs nothing. Here exiting IS the action, so a
        # guard that failed that way would drop wakes on any unreadable or half-written file -- turning
        # a memory cost into a correctness one. So ONLY a well-formed token that is not mine stands this
        # watcher down. Missing file, unreadable file, torn read, anything unparseable: keep watching,
        # which degrades to exactly the behaviour that shipped before this guard existed.
        if ($ownerFile) {
            $owner = $null
            try { $owner = [System.IO.File]::ReadAllText($ownerFile) } catch { }
            if ($owner -and $owner -match '^\d+ [0-9a-fA-F-]{36}$' -and $owner -ne $myToken) { exit 0 }
        }

        foreach ($oldKey in $oldKeys) { Move-LegacyInbox -Root $root -Key $key -LegacyKey $oldKey }
        # The idle case first, and cheaply: an inbox with no *.json file at all needs no listing of
        # FileInfo objects and no predicate. It can only say "maybe" or "nothing", never skip a file
        # the full listing below would see, since every name this channel mints ends in .json. The
        # enumerator is disposed explicitly so no directory handle outlives the pass.
        $maybe = $false
        try {
            if ([System.IO.Directory]::Exists($inboxDir)) {
                $e = [System.IO.Directory]::EnumerateFiles($inboxDir, '*.json').GetEnumerator()
                try { $maybe = $e.MoveNext() } finally { $e.Dispose() }
            }
        }
        catch { $maybe = $true }
        if ($maybe) {
            # "MAIL THIS SESSION HAS NOT BEEN SHOWN", NOT "THE INBOX IS NON-EMPTY". Those were the same
            # question until the drain stopped consuming at SessionStart: mail it shows now STAYS in the
            # inbox until the session's next turn boundary, so a non-empty inbox is the steady state
            # rather than the arrival signal. Measured against the earlier form: a re-armed watcher fired
            # immediately on held mail, ran the drain, got its zero-delivery injection, and rewoke the
            # session MID-TURN with "Nothing is being shown to you" -- a blocking interruption carrying
            # no content, repeatable for as long as the mail sat there.
            #
            # This is not a second copy of the drain's delivery logic: it asks only "is there anything
            # new for me", and the drain remains the one place a message is rendered, receipted and
            # consumed. An UNMARKABLE session falls back to the inbox test less no-wake broadcasts: the
            # drain has already told that session it cannot record displays for it, and a one-shot
            # watcher fires at most once anyway.
            # The files left out as no-wake broadcasts, for the shared-stem step after this listing.
            $held = [System.Collections.Generic.List[object]]::new()
            $pending = @(Get-ChildItem -LiteralPath $inboxDir -Filter *.json -File -EA SilentlyContinue |
                Where-Object {
                    if ($skip.Contains($_.Name)) { return $false }
                    $armTicks = 0L
                    if ($armSkip.TryGetValue($_.Name, [ref]$armTicks) -and $armTicks -eq $_.LastWriteTimeUtc.Ticks) { return $false }
                    # A cached no-wake verdict first: an announce can wait unshown for up to its TTL,
                    # so it should not pay the name parse and marker probe below on every pass.
                    $ck = "$($_.Name)|$($_.LastWriteTimeUtc.Ticks)|$($_.Length)"
                    $known = $false
                    if ($noWakeSeen.TryGetValue($ck, [ref]$known) -and $known) { $held.Add($_); return $false }
                    $p = Split-MailFileName -Name $_.Name
                    if (-not $p) { return $false }   # a name we did not mint; the drain will not show it
                    # Test-FilePresent, not File.Exists -- this channel's one probe, for the reason its
                    # header gives. Its failure direction here is an extra wake, never a missed one.
                    if ($sessionKey -and (Test-FilePresent -Path (Join-Path $shownDir "$($p.Stem)--$sessionKey.marker"))) { return $false }
                    # Last, so a file is read only once it is otherwise a candidate (see $isNoWake).
                    if ($noWakeSeen.TryGetValue($ck, [ref]$known)) { return -not $known }
                    if (& $isNoWake $_ $ck) { $held.Add($_); return $false }
                    $true
                })
            # At most 50 pending names per drain run, plus the twins below: the drain shows fewer than
            # that, and the names travel as one command-line argument, which has a length limit.
            # The NEWEST 50: stems lead with a timestamp, so a backlog of stuck older files cannot keep
            # a new arrival out of the set.
            $pending = @($pending | Sort-Object Name | Select-Object -Last 50)
            # After the cap, so a twin cannot push pending mail out of the set or be cut from beside it.
            # The block above $NO_WAKE_MAX_BYTES says why a left-out file sharing a stem with pending
            # mail is named too. Only the first of a stem in the drain's own order can hide the rest,
            # so one twin per stem is enough, and at most 50 are added. The stem set ignores case, as
            # the drain's does.
            if ($pending.Count -gt 0 -and $held.Count -gt 0) {
                $stems = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($f in $pending) { [void]$stems.Add((Split-MailFileName -Name $f.Name).Stem) }
                $twins = @(foreach ($h in @($held | Sort-Object Name)) {
                        if ($stems.Remove((Split-MailFileName -Name $h.Name).Stem)) { $h }
                    })
                if ($twins.Count -gt 0) { $pending = @(@($pending) + $twins | Sort-Object Name) }
            }
            # The same unchanged set that a drain run just showed nothing from is asked again only after
            # $RetrySeconds, so a file that stays unreadable costs a drain run per $RetrySeconds, not
            # per poll. Any new or rewritten file changes the signature and is asked about at once.
            $asking = & $signature $pending
            if ($pending.Count -gt 0 -and -not ($asking -eq $lastAsked -and [DateTime]::UtcNow -lt $nextAsk)) {
                # $OutputEncoding is what a pipe into a native command encodes with. The drain reads its
                # stdin as UTF-8 bytes (_hookinput.ps1), so it is set to that here rather than left to
                # the host's default, which is not UTF-8 under every PowerShell host.
                $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
                # Hand the same stdin straight through (but for a payload cwd that is gone; see below),
                # so the drain resolves the identical box, applies
                # the identical session filter, and writes the identical receipt. In wake mode the drain
                # writes the delivery to the -WakeOut file and marks the mail only after that write,
                # and its exit 2 says it wrote one.
                #
                # THE DELIVERY COMES BACK IN A FILE (-WakeOut), NOT ON THE DRAIN'S STDERR, which is
                # discarded. Only a run that exits 2 has its file copied to this hook's stderr. Inherited
                # stderr would carry every earlier run's stray output (a parse error mid `git pull`, a
                # binding error) into the hook's stream ahead of the wake, and a redirect of a child's
                # stderr captures differently under different PowerShell hosts. The price: the drain
                # marks the mail once the file is written, a moment before this copy reaches the hook's
                # stream, and nothing confirms the rewake reached the session. Mail marked for a wake
                # that never arrived is skipped by the next UserPromptSubmit drain; the next Stop drain
                # ignores marks, re-renders it and consumes it.
                $names = @($pending | ForEach-Object { $_.Name }) -join '/'
                # IN THE SESSION'S OWN BOX, NOT %TEMP%. The file holds a rendered mail body, so a watcher
                # killed between the drain's write and the finally below would leave it behind. In the
                # box it is under the box's own access, and a later arming in the same box removes it
                # once it is an hour old. A box that is never armed again keeps it: the drain's
                # retention sweep reads only a box's subdirectories.
                #
                # ANY BOX WRITER CAN ALSO WRITE THIS FILE, on a shared root from another PC too, so it is
                # never forwarded on trust. The drain creates it with CreateNew, so nothing already at the
                # path is written through, and prints the SHA-256 of what it wrote on stdout, which only
                # this process reads. A file that no longer hashes to that is not forwarded: the drain
                # has marked that mail by then, so the next UserPromptSubmit drain skips it and the next
                # Stop drain shows it.
                $wakeFile = Join-Path $boxDir "$WAKE_OUT_PREFIX$([guid]::NewGuid().ToString('N'))$WAKE_OUT_SUFFIX"
                $out = $null
                # The block above the loop lets the starting folder be deleted, and a file can then take
                # its name. The drain then starts in the folder the box is keyed on instead.
                if (-not (Test-Path -LiteralPath (Get-Location).ProviderPath -PathType Container)) { Set-Location -LiteralPath $boxPath }
                # The drain refuses a payload cwd that is gone, and with no pin it then reads no box. So
                # it is handed the box folder, which arming resolved that cwd to, with the other fields
                # it and _hookinput.ps1 read. Where the box folder is gone too, nothing wakes, at least
                # where the box is keyed on the deleted folder itself, as for one git ignores
                # (Resolve-BoxPath in mail-key.ps1).
                $send = $stdinRaw
                if ($hook.cwd -is [string] -and -not (Test-Path -LiteralPath $hook.cwd -PathType Container)) {
                    $sub = [ordered]@{}
                    foreach ($n in @('session_id', 'hook_event_name', 'source')) {
                        $field = $hook.PSObject.Properties[$n]
                        if ($field -and $null -ne $field.Value) { $sub[$n] = [string]$field.Value }
                    }
                    $sub.cwd = $boxPath
                    $send = $sub | ConvertTo-Json -Compress
                }
                # The finally runs on the `exit 2` too, so a delivered wake leaves no file behind.
                try {
                    $out = ($send | & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'mail-drain.ps1') -Wake -WakeNames $names -WakeOut $wakeFile 2>$null)
                    if ($LASTEXITCODE -eq 2) {
                        $said = $null
                        try { $said = [string](($out -join '') | ConvertFrom-Json -EA Stop).wakeSha256 } catch { }
                        $bytes = $null
                        try { $bytes = [System.IO.File]::ReadAllBytes($wakeFile) } catch { }
                        # Nothing is said on a mismatch: this process's stderr is the next wake's delivery.
                        if ($said -and $bytes -and $bytes.Length -gt 0 -and
                            [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)) -ceq $said) {
                            # stderr, then exit 2. That pair IS the delivery.
                            [Console]::Error.Write([System.Text.Encoding]::ASCII.GetString($bytes))
                            [Console]::Error.Flush()
                            exit 2
                        }
                    }
                }
                finally { Remove-Item -LiteralPath $wakeFile -Force -EA SilentlyContinue }
                # Nothing shown. ONLY a file the drain POSITIVELY names as not this session's mail (for
                # another session sharing this box) leaves the watch, so standing mail for someone else
                # cannot run the drain on every poll. Anything else is asked again: a root that did not
                # answer, a drain that timed out or crashed, a claim a sibling took, mail over the caps,
                # a file still being written. Skipping those would blind this watcher to that mail for
                # the rest of its window.
                $answer = $null
                if ($out) { try { $answer = ($out -join '') | ConvertFrom-Json -EA Stop } catch { } }
                if ($answer -and $answer.PSObject.Properties['notMine']) {
                    foreach ($n in @($answer.notMine)) { if ($n -is [string]) { [void]$skip.Add($n) } }
                }
                # The signature of what is still pending, so the not-mine names just dropped do not
                # make the same stuck remainder look new at the next poll.
                $lastAsked = & $signature @($pending | Where-Object { -not $skip.Contains($_.Name) })
                $nextAsk = [DateTime]::UtcNow.AddSeconds($RetrySeconds)
            }
        }
        Start-Sleep -Seconds $PollSeconds
    }
}
catch {
    exit 0
}
exit 0
