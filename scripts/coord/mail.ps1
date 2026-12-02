# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Asynchronous session-to-session mail for the sessions the realtime channel cannot reach.

.DESCRIPTION
    WHAT THIS IS FOR, AND WHAT IT IS NOT FOR. Claude Desktop sessions under one login already have a
    REALTIME channel: the ccd_session_mgmt send_message MCP tool, driven by the announce hook. That
    stays the path for desktop-to-desktop, and this script does not replace it. This is the ASYNC lane
    for the peers that channel structurally cannot address:

      - a session launched by the VS Code extension. The Desktop app's session tooling enumerates an
        in-memory map of sessions THE DESKTOP APP ITSELF SPAWNED, so a VS Code session is never entered
        into it -- not filtered, never registered -- and cannot be listed or messaged by it.
      - a session under a DIFFERENT login. Config roots (~/.claude plus each ~/.claude-account-N) are
        independent; a session is only visible to the login that owns it. Measured 2026-08-05: the
        Desktop sessions were on ~/.claude while the VS Code sessions were on a ~/.claude-account-N, in
        the same repo, at the same time.

    WHY A FILE AND NOT SOMETHING CLEVERER. A file write is the only transport that is blind to BOTH of
    those axes: it does not care which app spawned the recipient or which account it authenticated
    against. The peer-to-peer protocol compiled into claude.exe is inert (the registry field carrying a
    peer's socket address is written by no code path, and it fails silently green -- an empty peer list,
    not an error), so there is nothing to build on there.

    WHERE IT LIVES, AND WHY THAT SATISFIES THE PUBLIC-REPO RULE BY LOCATION.
    <shared root>/mail/, where the shared root is coord-root.ps1's answer. With nothing configured that
    is <git-common-dir>/mefor-coord/mail/ -- inside .git, shared by every worktree of this repo. With
    MEFOR_COORD_ROOT or root.toml set it is a share both PCs read (docs/COORD-SHARED-ROOT.md), and a
    root that does not answer REFUSES every verb here rather than falling back to a local queue the
    other PC never drains. Under .git, nothing
    under .git can be placed in a commit by any git command, and mefor-coord is not a ref namespace, so
    `push --mirror` cannot carry it either. Worktree paths and branch names are therefore written in
    PLAIN TEXT here, deliberately: the leak constraint is already satisfied by location, and hashing
    them would buy nothing while destroying the ability to read the queue with `ls` when it misbehaves.
    The only hashing here is for filename injectivity.

    ADDRESSING. A box is keyed by the recipient's WORKTREE, not by session id and never by worktree
    NAME. Three separate reasons, each measured:
      - a worktree NAME is a creation-time label and nothing keeps it current; one worktree was observed
        switched onto four different branches by four different sessions in a single day.
      - a session id churns. It is stable while a session lives, but /clear mints a new one, so mail
        addressed to an id can be stranded by a keystroke. Session id is kept as an optional FILTER on a
        message, not as the box key.
      - the worktree is what the work is attached to, and it is what a sender actually knows.
    A SEAT ID IS ALSO ACCEPTED, because a worktree path is per-PC. Measured 2026-10-21: a Manager on
    the second PC published its worktree path (on D:) and its seat id, and neither resolved here. The
    seat id is the seat record's directory name, and seat.ps1 names that directory with the SAME
    ConvertTo-BoxKey of the SAME worktree root the drain keys a box on, so it IS the mailbox key. It
    is accepted only when the shared seat registry holds a record under that name, which is this
    form's equivalent of the existing-directory gate on a path.
    THE KEY HASHES THE HOST TOO (docs/COORD-SHARED-ROOT.md, step 4), so a worktree at the same path on
    two PCs has two seat ids and two mailboxes. A path target is keyed for THIS PC, because a path is
    only an address on the PC that holds it; reach another PC's seat by its seat id. A seat id written
    before the change is the old path-only key. It is still accepted, and the mail goes to the box that
    seat's worktree and host key to now, never to the old box, which every PC at that path reads. A
    record under it that names no host is refused, and so is a seat id none of whose records names a
    worktree (under an old path-only id, one whose newest record names none): neither can be keyed to
    one PC's box. A newer record naming no worktree does not hide an older one under a current id.
    A cwd is matched case-insensitively and EXACTLY, never by prefix: every worktree cwd in this repo is
    an extension of the primary checkout's path, so a prefix match resolves any peer to some arbitrary
    worktree. VS Code also records a lowercase drive letter where the Desktop app records an uppercase
    one, so a case-sensitive compare splits one worktree into two boxes.

    THREE OBSERVABILITY RULES, each paid for by a real failure in this repo's history.
      1. What the recipient sees is a function of STATE. "No mail" must not render byte-identically to
         "the drain is not running". The defect this prevents is on record in announce-session.ps1: a
         hook that was wired, fired, resolved nothing and exited 0, for weeks, silently, and was
         indistinguishable from a healthy hook with no peers.
      2. A receipt records what was OBSERVED, not what was attempted. The existing announce receipts are
         written by the MODEL by hand, so they can assert a delivery that never happened. These are
         written by the drain at the moment it emits.
      3. Every observation carries its AS-OF time, and an undated observation is unusable rather than
         current. Measured 2026-08-05: a five-root hook table was accurate when taken and stale seven
         minutes later, and nothing in it recorded when it was read, so a stale reading was
         indistinguishable from a current one and two sessions disagreed about a file neither had
         misread.

    ATOMICITY, AND WHY THE MOVE'S THROW IS NOT THE SAFETY NET IT LOOKS LIKE. Every message is written
    to a unique name under tmp/ and then moved into place, so a reader never sees a half-written
    message: it appears whole or not at all. That half stands -- the rename is atomic on NTFS.

    What does NOT stand is the claim this paragraph used to make, that the move "throws if the target
    exists" and that a unique id therefore removes the question. The move RETURNS SUCCESS WITHOUT
    MOVING for losers under contention, so a silent loser would have been reported here as "Queued"
    while its message was gone, with no error anywhere.

    So the safety property does not rest on the throw. It rests on construction: every destination in
    this system embeds a per-attempt CLAIM TOKEN that no other writer can mint, and the mover then
    proves it holds that destination by OPENING it exclusively -- Exists alone is not enough either,
    for a reason that only shows up across processes. A throw is treated as a report, never as proof
    of either outcome. One definition of all that, in scripts/coord/mail-claim.ps1, shared with the
    drain; the measurement behind it -- every arm, every control, and why scripts/coord/claim.ps1 is
    not affected -- is in docs/adr/0161-async-session-mail-for-unreachable-peers.md and nowhere else.

    WHO CAN WRITE TO A BOX. Anyone running under this Windows account, and nothing checks. Every
    from.* field is a string the writer chose, so the drain renders them labelled [UNVERIFIED] and
    never as provenance. No authentication is planned -- see docs/SESSION-MAIL.md, "The write side is
    unauthenticated", for why a MAC here would be theatre.

    WHAT MAY NEVER GO IN A BODY. No message content, no PHI, no secrets -- synthetic or real. Mail the
    PATH to a file instead. Delivery copies the body into the recipient's transcript, which nothing in
    this repo can delete. The rule and its reasoning are in docs/SESSION-MAIL.md, "What may never go
    in a message body"; this is the pointer.

    FAIL OPEN, ALWAYS. Nothing here may block a prompt, a tool call or a turn. Every entry point
    catches, and the hook that consumes this exits 0 on any error.

.EXAMPLE
    pwsh -NoProfile -File scripts\coord\mail.ps1 -Send -To C:\path\to\worktree -Body "the ADR number is 0161"
    pwsh -NoProfile -File scripts\coord\mail.ps1 -List
    pwsh -NoProfile -File scripts\coord\mail.ps1 -Status
    pwsh -NoProfile -File scripts\coord\mail.ps1 -Expiring -WithinHours 24
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    # NOT Mandatory, ON PURPOSE. -To and -Body exist only in this set, so a call that passes them but
    # forgets -Send still binds here. With -Send Mandatory, PowerShell then PROMPTS on stdin for it, and
    # a caller whose stdin stays open and silent (the Bash tool) waits forever. Measured 2026-10-13/14:
    # four sends hung. The one box checked got nothing. The refusal is right after this param block.
    [Parameter(ParameterSetName = 'Send')][switch]$Send,
    # Recipient worktree. A path (matched case-insensitively and exactly), a seat id from the shared
    # seat registry (e.g. autonomy-plan-62022e2c, for a seat on another PC), or "all" to broadcast to
    # every live peer in this repo. Defaults to nothing: refusing to guess is the point.
    [Parameter(ParameterSetName = 'Send')][string]$To,
    [Parameter(ParameterSetName = 'Send')][string]$Body,
    # Optional: only deliver if the reading session has this id. Use when the message is only meaningful
    # to one specific session and would be misleading to whoever occupies that worktree next.
    [Parameter(ParameterSetName = 'Send')][string]$ToSessionId,
    # How long the message stays deliverable. Past this it is swept to expired/ rather than shown, so a
    # session that starts next week is not told to act on something from last Tuesday.
    #
    # RAISED 720 -> 4320 (12h -> 72h) on 2026-08-11, because 12h was measured to be SHORTER THAN THE GAP
    # IT HAD TO SURVIVE. The delivery points are SessionStart, UserPromptSubmit and Stop, so a recipient that is closed --
    # or idle -- overnight receives nothing until someone opens it. At 720 an ordinary overnight gap
    # expired the mail. Expiry is the only place in this transport where a message is genuinely LOST
    # rather than merely late, and it was reachable by doing nothing.
    #
    # CORRECTED (BACKLOG #1386): this said expiry is silent in both directions. Since BACKLOG #1228
    # it is not always: the recipient is told a swept id only if the sweeping drain emits output, as
    # at least a drain that shows mail or one at SessionStart does. The sender learns from the
    # 'expired-unshown' receipt, when that write succeeds, after the loss, or before it from
    # -Expiring, below.
    #
    # 72h is chosen to span a weekend, which is the longest gap a working session is expected to sit
    # through. It does NOT abandon the staleness argument above -- a three-day-old instruction is still
    # refused rather than acted on. If you need longer, pass -TtlMinutes explicitly and say why; do not
    # raise this default again without re-stating what gap it now has to cover.
    [Parameter(ParameterSetName = 'Send')][int]$TtlMinutes = 4320,
    [Parameter(ParameterSetName = 'Send')][ValidateSet('note', 'handoff', 'alert', 'broadcast')][string]$Kind = 'note',

    [Parameter(ParameterSetName = 'List', Mandatory)][switch]$List,
    # The caller's OWN sent mail still in a recipient's inbox (not consumed) whose TTL falls within
    # -WithinHours, past-TTL-but-unswept included. The warning BEFORE expiry (BACKLOG #1386). It is
    # sender-side on purpose: the recipient that loses mail is an idle one, and it runs no drain.
    # NOT Mandatory, for the reason given at $Send: -WithinHours alone would bind this set and prompt.
    [Parameter(ParameterSetName = 'Expiring')][switch]$Expiring,
    [Parameter(ParameterSetName = 'Expiring')][ValidateRange(1, 8760)][int]$WithinHours = 24,
    [Parameter(ParameterSetName = 'Status', Mandatory = $false)][switch]$Status,
    [switch]$Json,
    # Overridable so tests exercise the real logic against a fixture instead of the live queue.
    [string]$MailRoot
)

$ErrorActionPreference = 'Stop'

# A CLAUDE CODE CLOUD SESSION REACHES NO OTHER SESSION THROUGH THIS SCRIPT: its --git-common-dir is
# the VM's own clone, so a write would "succeed" where nobody reads. CLAUDE.md section 5, "A cloud
# session is a Builder in its own session"; tests/test_coord_cloud_refusal.py holds the copies equal.
if ($env:CLAUDE_CODE_REMOTE -eq 'true') {
    [Console]::Error.WriteLine('mail.ps1: refused in a Claude Code cloud session (CLAUDE_CODE_REMOTE=true). This VM''s .git/mefor-coord reaches no other session, so nothing was read or recorded.')
    exit 3
}

# Send-set arguments without -Send: refuse by name, before anything is read or written. See $Send.
if ($PSCmdlet.ParameterSetName -eq 'Send' -and -not $Send) {
    throw "Send arguments were given without -Send. Nothing was sent. Add -Send and re-run."
}
if ($PSCmdlet.ParameterSetName -eq 'Expiring' -and -not $Expiring) {
    throw "-WithinHours was given without -Expiring. Nothing was read. Add -Expiring and re-run."
}

# --- Location ------------------------------------------------------------------------------------

# Where the queue lives. One definition, shared by every coordination script; see its header.
. "$PSScriptRoot\coord-root.ps1"

# mail/ and seats/ are both SHARED kinds on one root, so it is resolved and probed once per run.
$script:MailSharedRoot = $null
function Get-MailSharedRoot {
    if ($null -eq $script:MailSharedRoot) { $script:MailSharedRoot = Resolve-CoordSharedRoot -From (Get-Location).Path }
    return $script:MailSharedRoot
}

function Get-MailRoot {
    param([string]$Override)
    if ($Override) { return $Override }
    # On Error this refuses and never falls back to the local root: a send queued there would sit in
    # a box the other PC's drain never reads, under a "Queued" line.
    $r = Get-MailSharedRoot
    if ($r.Error) {
        throw "REFUSED: the shared mail root did not resolve, so nothing was read or sent: $($r.Error)"
    }
    return (Join-Path $r.Path 'mail')
}

function Get-SeatsDirForMail {
    # The seat registry a seat-id recipient is looked up in. Under -MailRoot (the test fixture) it is
    # the sibling seats/ directory, which is where the resolver puts it beside a real mail root.
    param([string]$MailRootUsed, [string]$Override)
    if ($Override) { return (Join-Path (Split-Path -Parent $MailRootUsed) 'seats') }
    $r = Get-MailSharedRoot
    if ($r.Error) {
        throw "REFUSED: the shared seat registry did not resolve, so a seat id cannot be looked up: $($r.Error)"
    }
    return (Join-Path $r.Path 'seats')
}

function Get-PrintableField {
    # A message-supplied field made safe to print on one line. A minimal copy of the drain's Get-Fold
    # (mail-drain.ps1), which lives in a hook this file cannot dot-source: control characters and line
    # breaks become spaces, anything else outside printable ASCII becomes '?', whitespace collapses,
    # and the result is capped. Without it a to.cwd holding a newline would print its own line.
    param($Text, [int]$Cap = 240)
    $t = ([string]$Text) -replace '[\p{C}]', ' '
    $t = ($t -replace '[^\x20-\x7E]', '?' -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Cap) { $t = $t.Substring(0, $Cap - 3) + '...' }
    return $t
}

function Get-EndedSeatWarning {
    # One WARNING line when the newest seat record in a recipient's box reads lifecycle `closed` or
    # `handed` (coord-root.ps1, Get-CoordSeatEnded), else $null. That record need not be the
    # recipient session's own: at least -SessionId, -Worktree, a CLI run from a cwd in that worktree
    # and the shared nosid.json put other sessions' records in the box, and a later pass carries a
    # lifecycle it did not set. So the line names what the record reads, never who wrote it or that
    # anyone ended. A warning and never a refusal: a session that started in that worktree, the
    # closer included, can still read the box. Any read failure says nothing, so the send still
    # fails open.
    param([string]$SeatsDir, [string]$Key, [string]$Label)
    try {
        $ended = Get-CoordSeatEnded -Dir (Join-Path $SeatsDir $Key)
        if (-not $ended) { return $null }
        # Hedged, because the drain never reads lifecycle: where the drain hook is wired, a session
        # that closed and stays open, even idle, can drain the box when it takes its next turn,
        # and so can another session that started in that worktree (the drain reads the box of the
        # worktree a session started in, so one that cd'd in does not). The drain runs at
        # SessionStart, UserPromptSubmit and Stop, so the consequent names a start and a turn, and
        # says "may" because at least a root that does not wire the hook drains at none of them.
        return ("WARNING: the newest seat record for $(Get-PrintableField $Label) reads lifecycle " +
            "'$($ended.Lifecycle)' at $($ended.At). This mail may sit unread until a session starts " +
            "in that worktree or one that started there takes another turn, or expire unshown at its TTL.")
    } catch { return $null }
}

function Resolve-SeatRecipient {
    # A seat id -> the mailbox it names, or $null when the registry holds no such seat. Returns the
    # worktree and host of the record chosen below, for the message's `to` block, as recorded facts.
    #
    # The id shape is ConvertTo-BoxKey's output: a lowercase slug, a dash, eight hex. Anything else
    # cannot be a box key, so it is never looked up -- a bare worktree NAME must keep failing loudly.
    param([string]$Id, [string]$SeatsDir)
    if ($Id -cnotmatch '\A[a-z0-9._-]+-[0-9a-f]{8}\z' -or $Id.StartsWith('.')) { return $null }
    $dir = Join-Path $SeatsDir $Id
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return $null }
    # The NEWEST RECORD THAT NAMES A WORKTREE, not the newest file (#8251 item 46, the shadowing
    # retire-handoffs fixed for BACKLOG #5598). At least -SessionId, a CLI run and the shared
    # nosid.json write other sessions' records into this box, so a newer record with a blank or
    # missing worktree, or a file that parses to no record at all, would shadow an older record
    # that keys the box, and refuse a send it can address. The worktree and the host are taken from
    # the same record. A worktree is named only as non-blank text; anything else names none.
    #
    # EXCEPT UNDER A LEGACY ID, the path-only key below, and wherever else the older record does not
    # key this box. A legacy box is shared by every PC at the path, so a skipped newer record may be
    # this PC's and the older one another PC's, and keying by the older record's host could queue the
    # mail to a box this seat's session never drains. There the newest parsed file decides, as it did
    # before, and one naming no worktree refuses.
    $namesWorktree = {
        param($r)
        $r.PSObject.Properties.Name -contains 'worktree' -and $r.worktree -is [string] -and $r.worktree.Trim()
    }
    # A newer file is skipped only for a record that VERIFIABLY keys this box: its worktree and host
    # give back $Id through ConvertTo-BoxKey. Anything else -- a legacy id, a record whose spelling
    # keys elsewhere, a host that cannot be read -- falls back to the newest parsed file, as before.
    $best = $null
    $newest = $null
    $parsed = $false
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.json -File -EA SilentlyContinue |
            Sort-Object LastWriteTimeUtc -Descending)) {
        try { $rec = Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop } catch { continue }
        if (-not $parsed) { $newest = $rec; $parsed = $true }
        if ($rec -isnot [System.Management.Automation.PSCustomObject]) { continue }
        if (& $namesWorktree $rec) { $best = $rec; break }
    }
    # A directory with no readable record is not evidence a seat exists; refuse rather than mint.
    if (-not $parsed -or $null -eq $newest) { return $null }
    if ($null -eq $best) { $best = $newest }
    if (-not [object]::ReferenceEquals($best, $newest)) {
        $keysHere = $false
        try {
            $bestHost = Get-CoordRecordHost $best
            $keysHere = $bestHost -and $bestHost -ne $script:CoordUnreadableHost -and
                $Id -ceq (ConvertTo-BoxKey -Path ([string]$best.worktree) -HostName $bestHost)
        } catch { $keysHere = $false }
        if (-not $keysHere) { $best = $newest }
    }
    if ($best -isnot [System.Management.Automation.PSCustomObject]) {
        throw ("Refusing to send: seat '$Id' is in the shared seat registry, but the record read for it " +
            "names no worktree, so its mailbox cannot be keyed. Send to the worktree path instead.")
    }
    $wt = if (& $namesWorktree $best) { [string]$best.worktree } else { '' }
    $seatHost = Get-CoordRecordHost $best
    # A SEAT ID PUBLISHED BEFORE THE HOST JOINED THE KEY is the old path-only key. Mail is never
    # written under it: on a shared root every PC at that path would read that box. It goes to the box
    # the same worktree and host key to now, which is the one the recipient's drain reads. A record
    # with no worktree cannot be told from a legacy one, so it REFUSES the send. So does a worktree
    # that does not normalise to a path, and a legacy id whose record names no host or a host that is
    # not text: that record may be another PC's, and keying it with this PC's host would queue the
    # mail to a box nobody drains. A hostless record is never defaulted to this PC here. These
    # throw rather than return $null: the seat IS in the registry, so the caller's "not a seat id"
    # would send the operator looking for a typo.
    if (-not $wt.Trim()) {
        throw ("Refusing to send: seat '$Id' is in the shared seat registry, but the record read for it " +
            "names no worktree, so its mailbox cannot be keyed. Send to the worktree path instead.")
    }
    $key = $Id
    $legacy = $null
    try { $legacy = ConvertTo-LegacyBoxKey -Path $wt }
    catch {
        throw ("Refusing to send: seat '$Id' is in the shared seat registry, but its recorded " +
            "worktree '$wt' does not normalise to a path, so its mailbox cannot be keyed.")
    }
    if ($legacy -and $Id -ceq $legacy) {
        if (-not $seatHost -or $seatHost -eq $script:CoordUnreadableHost) {
            throw ("Refusing to send: seat '$Id' is a seat id from before the host joined the key, " +
                "and its newest record names no readable host, so it cannot be keyed to one PC. Send to the " +
                "worktree path on its PC, or to the seat's current seat id.")
        }
        $key = ConvertTo-BoxKey -Path $wt -HostName $seatHost
    }
    return [pscustomobject]@{ Key = $key; Worktree = $wt; Host = $seatHost }
}

# The worktree -> box key function. ONE definition, shared with the drain hook: if the two ends
# computed different keys, mail would be written to a box nobody reads and BOTH sides would look
# healthy. See mail-key.ps1 for why the normalisation is load-bearing.
. "$PSScriptRoot\mail-key.ps1"

# The claim primitive is shared with the drain for exactly the reason the box key is: three call sites
# hand-rolling "did my move win" is three chances for one of them to drift back to a check that was
# measured unable to tell a winner from a loser. See mail-claim.ps1.
. "$PSScriptRoot\mail-claim.ps1"

# New-MessageId now lives in mail-key.ps1, next to Test-MailStem. See that file's header for why.

# Receiver-side caps, ADVISORY COPIES. The ENFORCING copy is the constants at the top of
# scripts/hooks/mail-drain.ps1; these exist so the sender can warn at send time and so -Status can
# predict what the next drain will show. They are duplicated and must be changed together -- anyone
# who can write a file straight into an inbox never runs this code, which is why the drain has to be
# the copy that binds.
$MAIL_CAP_MESSAGES = 5
$MAIL_CAP_BODY_BYTES = 2000
$MAIL_CAP_TOTAL_BYTES = 12800
$MAIL_CAP_LINE_CHARS = 240

function Initialize-Box {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Key)
    # claiming/, stranded/ and shown/ are the drain's, but they are created HERE because Initialize-Box
    # is the one place a box comes into existence -- a drain must be able to claim from, or mark in, a
    # box an older sender created without first having to invent the directory layout for itself.
    foreach ($sub in @('inbox', 'seen', 'done', 'expired', 'claiming', 'stranded', 'shown')) {
        $p = Join-Path $Root "box/$Key/$sub"
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    foreach ($sub in @('tmp', 'receipts')) {
        $p = Join-Path $Root $sub
        if (-not (Test-Path -LiteralPath $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
}

# --- Write ---------------------------------------------------------------------------------------

# Write-then-move, then VERIFY. The destination carries a claim token no other writer can mint, and
# publishing is decided by whether this process can OPEN its own destination -- not by whether the move
# threw, which was measured to say nothing either way, and not by Exists alone, which was measured to
# return a transient false positive across processes. See the ATOMICITY paragraph in the header.
#
# The tmp name carries the token too, so no two senders can ever share a source path. That removes the
# shared-source arm at this site by construction rather than detecting it afterwards.
function Write-Message {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][hashtable]$Message
    )
    Initialize-Box -Root $Root -Key $Key
    $tok = New-ClaimToken
    $tmp = Join-Path $Root "tmp/$($Message.id)--$tok.json"
    # ASCII on purpose: this is read back by a hook that must not depend on console encoding.
    Set-Content -LiteralPath $tmp -Value ($Message | ConvertTo-Json -Depth 8) -Encoding ascii
    $r = Move-Claimed -Source $tmp -DestinationDir (Join-Path $Root "box/$Key/inbox") -Stem $Message.id -Token $tok
    if (-not $r.Won) {
        # Never orphan the tmp -- claim.ps1:279 states the same rule for the claim registry, and for
        # the same reason: a file nothing ever removes accumulates for the life of the repo.
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Publish FAILED for box $Key -- the message was NOT queued. $($r.Error)"
    }
    # A move keeps the write time of the tmp/ write, and mail-watch.ps1 reads the write time as when
    # the file arrived (its "A WRITE TIME IS NOT AN ARRIVAL TIME" block): a file it saw at arm time is
    # watched again once this changes it. So stamp the inbox copy now. Best effort: a drain may
    # already have claimed it, and a failure leaves the tmp/ write time, the earlier behaviour.
    try { [System.IO.File]::SetLastWriteTimeUtc($r.Path, [DateTime]::UtcNow) } catch { }
    return $r.Path
}

function New-Message {
    param(
        [Parameter(Mandatory)][string]$Body,
        [Parameter(Mandatory)][string]$ToCwd,
        [string]$ToSessionId,
        [string]$Kind = 'note',
        # Kept in step with the parameter default above deliberately: every caller passes -TtlMinutes
        # explicitly, so this is the value a FUTURE caller that forgets to would silently get. Two
        # defaults that disagree is the shape where the tested path and the shipped path diverge.
        [int]$TtlMinutes = 4320
    )
    $now = [DateTime]::UtcNow
    return @{
        v            = 1
        id           = New-MessageId
        kind         = $Kind
        createdUtc   = $now.ToString('o')
        expiresUtc   = $now.AddMinutes($TtlMinutes).ToString('o')
        # Who sent it, so the recipient can weigh it. Filled from the environment the sender runs in;
        # every field is best-effort and absent rather than guessed.
        from         = @{
            sessionId = $env:CLAUDE_SESSION_ID
            cwd       = (Get-Location).Path
            branch    = (& git rev-parse --abbrev-ref HEAD 2>$null)
            host      = $env:COMPUTERNAME
        }
        to           = @{
            cwd       = $ToCwd
            sessionId = $ToSessionId
        }
        body         = $Body
    }
}

# --- Read ----------------------------------------------------------------------------------------

function Get-BoxMessages {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Key, [string]$Sub = 'inbox')
    $dir = Join-Path $Root "box/$Key/$Sub"
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    $out = @()
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.json -EA SilentlyContinue | Sort-Object Name)) {
        try {
            $m = Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop
            $out += [pscustomobject]@{ Message = $m; File = $f.FullName }
        }
        catch {
            # A message we cannot parse is a message we must not silently drop. Surface it as a row with
            # a null body so the count still reflects what is physically in the box.
            $out += [pscustomobject]@{ Message = $null; File = $f.FullName }
        }
    }
    return $out
}

function Get-BoxShownCount {
    # SHOWN-AND-HELD MARKERS, counted as PLAIN FILES. Deliberately not Get-BoxMessages: that parses JSON
    # messages, and a marker is not a message -- it is a name, and the name is the whole fact.
    #
    # IT IS A MARKER COUNT, NOT A MESSAGE COUNT, and the two differ by design. Under the accepted
    # duplicate, one message shown to two sessions carries two markers, so this can exceed the inbox
    # count. Reporting it as a message count would be an instrument answering a question one step to the
    # side of the one asked.
    #
    # ONLY NAMES THIS CHANNEL MINTED ARE COUNTED. -Filter '*.marker' is a Windows wildcard, not a suffix
    # test, and a file in shown/ that this channel did not write is not evidence about this channel --
    # counting it would let anything able to write into the box inflate a number an operator reads as
    # "mail already shown". The drain reports such files separately and leaves them alone; so does this.
    #
    # AND ONLY MARKERS WHOSE MESSAGE IS STILL HERE. A marker outlives its message by design: the session
    # that consumes a message removes only ITS OWN marker, so under the accepted duplicate the other
    # session's marker survives until the next drain's orphan sweep. Counting those produced a reading
    # that contradicted itself in the same sentence -- "In the inbox: 0, of which 1 have already been
    # shown ... and are held" -- and the parenthetical offered on the next line explained it with a
    # cause that was not the one operating.
    #
    # inbox/ ONLY, and NOT the drain's live set, which also spans claiming/. The number this feeds is
    # read inside the sentence "in the inbox, of which N have been shown", and a claimed message has
    # LEFT the inbox. Counting it there would put the same contradiction back one case narrower. The
    # cost is that a message mid-consume is under-reported for the length of one claim, which is a
    # transient understatement rather than a false statement.
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Key)
    $dir = Join-Path $Root "box/$Key/shown"
    if (-not (Test-Path -LiteralPath $dir)) { return 0 }
    $live = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $inboxD = Join-Path $Root "box/$Key/inbox"
    if (Test-Path -LiteralPath $inboxD) {
        foreach ($f in @(Get-ChildItem -LiteralPath $inboxD -Filter *.json -File -EA SilentlyContinue)) {
            $p = Split-MailFileName -Name $f.Name
            if ($p) { [void]$live.Add($p.Stem) }
        }
    }
    return @(Get-BoxShownMarkerStems -Root $Root -Key $Key | Where-Object { $live.Contains($_) }).Count
}

function Get-BoxShownMarkerStems {
    # The message stem of every shown marker this channel minted in a box, one entry PER MARKER, so a
    # message shown to two sessions appears twice. The one reading of shown/, for Get-BoxShownCount and
    # -Expiring; a file whose name this channel did not mint is left out, as the drain leaves it alone.
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Key)
    $dir = Join-Path $Root "box/$Key/shown"
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.marker -File -EA SilentlyContinue)) {
        $mp = Split-ShownMarkerName -Name $f.Name
        if ($mp) { $mp.Stem }
    }
}

# --- Entry points --------------------------------------------------------------------------------

$root = Get-MailRoot -Override $MailRoot

if ($Send) {
    if (-not $Body) { throw "-Body is required." }
    if ($Body.Length -gt $MAIL_CAP_BODY_BYTES) {
        throw ("-Body is $($Body.Length) characters; the receiver renders at most $MAIL_CAP_BODY_BYTES per message and " +
            "truncates the rest. Write the long form to a file in your worktree and mail the PATH. " +
            "There is AT LEAST ONE MORE CAP this sender also checks -- a per-line one -- and the drain " +
            "may apply others: passing here is not a prediction that your message renders whole. " +
            "(This check is a courtesy, NOT a control: the cap that binds is in mail-drain.ps1, because " +
            "anyone who can write a file into the inbox never runs this code.)")
    }
    # SECOND ARM, and the two are disjoint: a body well under the byte cap still loses any line over
    # $MAIL_CAP_LINE_CHARS, cut mid-sentence at render. Measured 2026-08-18 across five senders, the
    # byte arm alone missed every line-cap truncation in the corpus -- the caps bind independently, so
    # one test cannot stand in for the other.
    #
    # Deliberately measured on the RAW line, not a folded copy. The drain folds before it cuts, and
    # folding only ever SHORTENS (control chars and non-ASCII map 1:1, whitespace runs collapse, Trim
    # trims), so raw <= cap implies folded <= cap and this arm has no false negatives. It can refuse a
    # whitespace-heavy line the renderer would have kept -- accepted, because the alternative is a
    # SECOND copy of Get-Fold in the sender, and this file's own header says why duplicated logic here
    # is the thing that drifts. The over-refusal is visible in the message below rather than silent.
    $long = @($Body -split "`r?`n" | Where-Object { $_.Length -gt $MAIL_CAP_LINE_CHARS })
    if ($long.Count -gt 0) {
        $worst = ($long | Measure-Object -Property Length -Maximum).Maximum
        throw ("-Body has $($long.Count) line(s) over $MAIL_CAP_LINE_CHARS characters (longest $worst); " +
            "the receiver folds each line and cuts what is left over $MAIL_CAP_LINE_CHARS, so those lines " +
            "arrive truncated mid-sentence even though the body is under the $MAIL_CAP_BODY_BYTES-byte cap. " +
            "Wrap the body, or write the long form to a file and mail the PATH. A line just over may " +
            "survive intact if it carries runs of whitespace, which the fold collapses first. " +
            "This arm and the byte arm above are what THIS sender checks; the drain may cut for reasons " +
            "neither of them models, so clearing both is not a guarantee of an intact render. " +
            "(A courtesy like the byte check above, NOT a control: mail-drain.ps1 holds the cap that binds.)")
    }
    if (-not $To) { throw "-To is required (a worktree path or a seat id). Refusing to guess a recipient." }

    $targets = @()
    # Seat-id recipients, kept apart from $targets because they are gated by the registry, not by
    # the existing-directory test below: a seat on another PC has no directory here by construction.
    $seatTargets = @()
    if ($To -ieq 'all') {
        # Broadcast: every live peer in this repo EXCEPT this one. Uses the shared roster so there is
        # exactly one notion of "who is here" -- see scripts/coord/presence.ps1.
        # CAPTURE STDERR, DO NOT DISCARD IT. presence.ps1 deliberately writes an "UNAVAILABLE" receipt
        # to stderr precisely so that "the fence could not look" stops rendering as an
        # indistinguishable empty list on stdout -- its own comment says so. This call used to end in
        # `2>$null`, which threw that receipt away and then printed a line claiming the empty result
        # meant "the roster returned nobody, not the roster could not look". It could not know that:
        # the only channel carrying the difference had just been suppressed. A message asserting a
        # distinction the code destroyed is a compensating control resting on a false premise.
        $rosterErr = @()
        $rosterJson = & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'presence.ps1') -Json 2>&1 |
            ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) { $rosterErr += [string]$_; }
                else { $_ }
            }
        $rosterUnavailable = @($rosterErr | Where-Object { $_ -match 'UNAVAILABLE' }).Count -gt 0
        $roster = @()
        try { $roster = @($rosterJson | ConvertFrom-Json) } catch { $roster = @(); $rosterUnavailable = $true }
        $me = (Get-Location).Path.TrimEnd('\', '/').ToLowerInvariant()
        foreach ($r in $roster) {
            # Cwd, NOT Worktree. `Worktree` is the roster's DISPLAY LABEL -- a bare leaf name like
            # `builder-<n>-session-<hex>` -- while `Cwd` carries the addressable absolute path. The two
            # fields answer neighbouring questions and only one of them is an address.
            #
            # MEASURED 2026-08-13, AND IT HAD EATEN EVERY BROADCAST THIS REPO EVER SENT.
            # ConvertTo-BoxKey slugs the LEAF but hashes the FULL PATH, so hashing a bare label yields
            # `<leaf>-<hash-of-label>` sitting beside the real `<leaf>-<hash-of-path>`: same visible
            # name, different key, and no reader ever drains it. Found 40 messages stranded across 10
            # such boxes -- including an OWNER-AFK "keep working" broadcast to all 8 seats that nobody
            # received. An `ls` of box/ looks entirely CORRECT, which is exactly why it survived.
            #
            # The single-recipient branch below never carried this bug because it runs Resolve-Path.
            # That asymmetry is also why the receipts looked healthy: direct sends worked, broadcasts
            # vanished, and the channel appeared to be up.
            if (-not $r.Cwd) { continue }
            if ($r.IsSelf) { continue }
            # This comparison used to be made against $r.Worktree -- a bare name tested against an
            # absolute path, so it could never match and NEVER excluded anyone. Self-exclusion rested
            # entirely on IsSelf. Against Cwd it finally does the job it was written to do.
            if ($r.Cwd.TrimEnd('\', '/').ToLowerInvariant() -eq $me) { continue }
            $targets += $r.Cwd
        }
        if ($targets.Count -eq 0) {
            # THE TWO CASES ARE NOW SEPARATED BY EVIDENCE RATHER THAN BY ASSERTION, and they exit
            # differently: an empty roster is a real answer, an unavailable one is a non-answer and must
            # not read as "nobody is here".
            if ($rosterUnavailable) {
                Write-Host ""
                Write-Host "ROSTER UNAVAILABLE -- nothing was broadcast, and this is NOT 'nobody is live'." -ForegroundColor Yellow
                Write-Host "  presence.ps1 could not measure who is here, so an empty peer list proves nothing."
                foreach ($e in $rosterErr) { Write-Host "  $e" -ForegroundColor Yellow }
                Write-Host "  Run scripts\coord\presence.ps1 to see why, then re-send."
                Write-Host ""
                exit 1
            }
            Write-Host "No live peers to broadcast to. Nothing written."
            Write-Host "  (The roster WAS readable and returned nobody -- presence.ps1 emitted no UNAVAILABLE receipt.)"
            exit 0
        }
    }
    elseif (Test-Path -LiteralPath $To -PathType Container) {
        $targets = @((Resolve-Path -LiteralPath $To).Path)
    }
    else {
        # Not a directory here. It may be a seat id for a seat on another PC; see ADDRESSING.
        $seat = $null
        if (-not [System.IO.Path]::IsPathRooted($To)) {
            $seat = Resolve-SeatRecipient -Id $To -SeatsDir (Get-SeatsDirForMail -MailRootUsed $root -Override $MailRoot)
        }
        if (-not $seat) {
            throw "Recipient worktree does not exist, and '$To' is not a seat id in the shared seat registry: $To"
        }
        $seatTargets = @($seat)
    }

    # NO TARGET BECOMES A BOX KEY UNTIL IT IS AN ABSOLUTE, EXISTING DIRECTORY.
    #
    # ConvertTo-BoxKey accepts ANY string and returns a plausible-looking key for it, so a wrong
    # target does not fail -- it silently mints a NEW box that no reader will ever drain, and then
    # reports "Queued 1 message(s)". A write into a black hole with a success message on top.
    #
    # This gate is DELIBERATELY REDUNDANT with both branches above: the broadcast branch now reads
    # Cwd and the single branch runs Resolve-Path, so neither should reach here with a bad target.
    # It exists because the failure is silent and permanent, and because the next caller to build
    # $targets some third way will not remember any of this. The cost is two Test-Path calls per
    # send; the thing it prevents cost 40 undelivered messages that nobody noticed for nine hours.
    foreach ($t in $targets) {
        if (-not [System.IO.Path]::IsPathRooted($t)) {
            throw ("Refusing to send: target '$t' is not an absolute path. A box key is derived from " +
                "the FULL path, so a bare name does not fail -- it mints an unread shadow box. " +
                "Pass a worktree path, not a worktree name.")
        }
        if (-not (Test-Path -LiteralPath $t -PathType Container)) {
            throw ("Refusing to send: target directory does not exist: $t " +
                "(a key would still be minted for it, and nothing would ever read that box).")
        }
    }

    # BACKLOG #1302 -- FAIL THE SENDER, WHO CAN FIX IT, RATHER THAN THE RECIPIENT, WHO CANNOT.
    #
    # A `-ToSessionId` from the wrong namespace is compared literally against the reading session's
    # harness id (`mail-drain.ps1`: `[string]$m.to.sessionId -ne $sessionId`), never matches, and the
    # message sits in the inbox until it is swept to expired/. MEASURED: six messages from one seat --
    # a level report, a CI mechanism diagnosis, two unprompted self-retractions and a request to pull
    # two items -- stranded for a whole session while the recipient read that lane as silent. The send
    # path printed `Queued 1 message(s)` for every one of them.
    #
    # THE ASYMMETRY IS THE DEFECT, and it is why this check goes HERE. The drain reports its side
    # ("N message(s) are addressed to a different session id and were left in the inbox"), but at
    # SessionStart ONLY: a Stop drain that shows nothing is silent, because output at Stop re-wakes the
    # model. So a recipient already running when the mail lands is NOT told. The SENDER is told nothing
    # either, and the sender is the only party who can correct the id.
    #
    # THE SHAPE: a harness session id is a bare UUID (the drain reads `$hook.session_id`). The MCP
    # namespace prefixes its own (`local_<uuid>`), and that is exactly the shape that stranded them --
    # two id spaces for one session, compared with `-ne`.
    #
    # PARTIAL CONTROL, AND RECORDING THAT IS PART OF THE FIX. This catches a wrong-NAMESPACE id. It
    # does NOT catch a correctly-shaped but STALE one -- an id belonging to a session that has since
    # ended fails identically and just as silently. A pass here is not a promise of delivery.
    #
    # MUST NOT TRIP ON THE ORDINARY CASE: no `-ToSessionId` at all is the normal broadcast, and it has
    # to keep delivering untouched. The guard is scoped to a value the caller actually supplied.
    if ($ToSessionId -and $ToSessionId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        throw (
            "-ToSessionId '$ToSessionId' is not a harness session id, so the drain would compare it " +
            "against the reading session's id, never match, and leave the message in the inbox until " +
            "it expired unshown. A harness session id is a " +
            "bare UUID; an id carrying a namespace prefix such as 'local_' belongs to a different id " +
            "space. Send with -To " +
            "<worktree path> and omit -ToSessionId unless you have the harness id."
        )
    }

    # PER-TARGET, NOT ALL-OR-NOTHING. Now that a publish can genuinely fail -- the verify is real, so a
    # move that did not happen is reported instead of assumed -- a broadcast that aborted on target 1
    # would hide targets 2..N, and one that swallowed the failure would put the defect back at the
    # reporting layer. Every target gets its own row and its own status.
    # One row per recipient. A path is keyed through Resolve-BoxPath and ConvertTo-BoxKey, the drain's
    # own two steps, so a subdirectory of a worktree addresses the box its session reads (BACKLOG
    # #7581); a seat id already IS the key.
    $rows = @()
    # Two targets in one worktree (a broadcast reaching a root session and a subdirectory session)
    # share one box, so the second is skipped rather than queue the same message twice.
    $keysSeen = [System.Collections.Generic.HashSet[string]]::new()
    # A broadcast never queues into the sender's OWN box: a peer elsewhere in the sender's worktree
    # shares it, and the sender's own drain would show and consume the copy. The roster's cwd
    # comparison above cannot see that, since the two cwds differ.
    if ($To -ieq 'all') { $null = $keysSeen.Add((ConvertTo-BoxKey -Path (Resolve-BoxPath -Path (Get-Location).Path))) }
    $folded = @()
    foreach ($t in $targets) {
        $k = ConvertTo-BoxKey -Path (Resolve-BoxPath -Path $t)
        if ($keysSeen.Add($k)) { $rows += [pscustomobject]@{ To = $t; Key = $k; Cwd = $t } }
        else { $folded += "$t (box $k)" }
    }
    # Said, so a target that got no copy of its own is not silent.
    foreach ($f in $folded) { [Console]::Error.WriteLine("mail.ps1: no separate copy for $f, which shares a box already addressed or the sender's own.") }
    foreach ($s in $seatTargets) {
        $label = if ($s.Host) { "$($s.Key) (seat on $($s.Host))" } else { "$($s.Key) (seat)" }
        $cwd = if ($s.Worktree) { $s.Worktree } else { $s.Key }
        $rows += [pscustomobject]@{ To = $label; Key = $s.Key; Cwd = $cwd }
    }

    $written = @()
    foreach ($r in $rows) {
        $msg = New-Message -Body $Body -ToCwd $r.Cwd -ToSessionId $ToSessionId -Kind $Kind -TtlMinutes $TtlMinutes
        try {
            $p = Write-Message -Root $root -Key $r.Key -Message $msg
            $written += [pscustomobject]@{ To = $r.To; Key = $r.Key; Id = $msg.id; File = $p; Status = 'queued'; Error = '' }
        }
        catch {
            $written += [pscustomobject]@{ To = $r.To; Key = $r.Key; Id = $msg.id; File = ''; Status = 'failed'; Error = $_.ToString() }
        }
    }

    # On stderr, so -Json output stays parseable. Get-MailRoot above already refused an unresolved
    # shared root, so a throw here is only a read failure, and it says nothing.
    # The records read are the ones under the box the mail went to, which is where any session keyed
    # to that box writes now; a legacy seat id's own directory is frozen and shared across PCs. Mail
    # addressed to one session is not judged by the box's newest record of any session, so it gets
    # none.
    $seatsDir = $null
    if (-not $ToSessionId) {
        try { $seatsDir = Get-SeatsDirForMail -MailRootUsed $root -Override $MailRoot } catch { }
    }
    if ($seatsDir) {
        foreach ($w in @($written | Where-Object { $_.Status -eq 'queued' })) {
            $warn = Get-EndedSeatWarning -SeatsDir $seatsDir -Key $w.Key -Label $w.To
            if ($warn) { [Console]::Error.WriteLine("mail.ps1: $warn") }
        }
    }

    if ($Json) { ($written | ConvertTo-Json -Depth 5 -AsArray) | Write-Output }
    else {
        $ok = @($written | Where-Object { $_.Status -eq 'queued' })
        $bad = @($written | Where-Object { $_.Status -ne 'queued' })

        Write-Host ""
        Write-Host "Queued $($ok.Count) message(s) as of $([DateTime]::UtcNow.ToString('o')):"
        foreach ($w in $ok) { Write-Host ("  {0}  ->  {1}" -f $w.Id, $w.To) }
        if ($bad.Count -gt 0) {
            Write-Host ""
            Write-Host "FAILED to queue $($bad.Count) message(s) -- these were NOT written:" -ForegroundColor Red
            foreach ($w in $bad) {
                Write-Host ("  {0}  ->  {1}" -f $w.Id, $w.To)
                Write-Host ("      {0}" -f $w.Error)
            }
        }
        Write-Host ""
        # The sender is told what queuing does and does NOT mean. A queued message is not a delivered one,
        # and the difference is the entire failure mode this channel is designed to make visible.
        Write-Host "  Queued is not delivered. It is delivered when that session's drain hook next runs and"
        Write-Host "  writes a receipt under mefor-coord/mail/receipts/<id>.json, keyed on the id above."
        # NAMING THE RECEIPT, NOT -Status, AND THAT IS A CORRECTION (BACKLOG #1228). -Status reports
        # THIS worktree's own box -- what was sent TO you -- so it can never answer "was the message I
        # SENT ever read". Pointing the sender at it sent them to a view that cannot contain the
        # answer, which is worse than silence because it looks like the check was performed.
        Write-Host "  Read that file to see what became of it. disposition 'shown-consumed' or"
        Write-Host "  'shown-held' means it was rendered; 'expired-unshown' means it reached its TTL"
        Write-Host "  before any session consumed it; no file at all means no drain has run yet, OR the"
        Write-Host "  receipt is older than the drain's retention window and has been swept."
        # THE SECOND HALF OF THAT LAST LINE IS NOT HEDGING. The drain sweeps receipts/ of files past
        # RETAIN_DAYS, so an absent receipt stopped meaning one thing the day that sweep shipped. A
        # sender reading the old sentence a week later would conclude their message was never drained,
        # which is a false statement rather than a missing one -- the failure the sweep's own guards
        # exist to prevent, one file over. Read it within the window, or not at all.
        #
        # The warning BEFORE 'expired-unshown' (BACKLOG #1386). A receipt can only report the loss.
        Write-Host "  Before that: mail.ps1 -Expiring lists your own mail still in an inbox near its TTL."
        Write-Host ""
    }
    if (@($written | Where-Object { $_.Status -ne 'queued' }).Count -gt 0) { exit 1 }
    exit 0
}

function Test-SentFromHere {
    # Whether a message's from block names this worktree on this PC. EXACT after raising a
    # subdirectory to its worktree root, never a prefix test: every worktree path here extends the
    # primary checkout's, so a prefix match would hand the primary every worktree's mail. The host is
    # judged by coord-root.ps1's one rule, Test-CoordRecordIsHere. A match is a claim, not provenance.
    # $Raised caches Resolve-BoxPath per sender cwd, which can call git, across one pass.
    param($Message, [Parameter(Mandatory)][string]$BoxNorm, [Parameter(Mandatory)][hashtable]$Raised)
    $from = $Message.from
    if ($from -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    $fromCwd = [string]$from.cwd
    if (-not $fromCwd.Trim() -or -not (Test-CoordRecordIsHere $from)) { return $false }
    $norm = ConvertTo-BoxKeyPath -Path $fromCwd
    if ($norm -ceq $BoxNorm) { return $true }
    if (-not $norm.StartsWith("$BoxNorm\", [StringComparison]::Ordinal)) { return $false }
    if (-not $Raised.ContainsKey($norm)) { $Raised[$norm] = ConvertTo-BoxKeyPath -Path (Resolve-BoxPath -Path $fromCwd) }
    return ($Raised[$norm] -ceq $BoxNorm)
}

function ConvertTo-ExpiringUtc {
    # ConvertFrom-Json has already turned the ISO stamp this sender writes into a DateTime. Anything
    # else is a stamp this sender did not write: it is counted as undated here rather than read with
    # a second copy of the drain's parser (ConvertTo-MailExpiryUtc in mail-drain.ps1), which is the
    # copy that decides.
    param($Value)
    if ($Value -isnot [DateTime]) { return $null }
    if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
    return $Value.ToUniversalTime()
}

if ($Expiring) {
    # THE WARNING BEFORE EXPIRY (BACKLOG #1386). Every box's inbox is read for mail this worktree
    # sent that is still there, so not consumed. HELD mail is listed too, flagged: a message a session
    # was shown but has not consumed (a shown marker or a receipt, which the drain writes when it
    # renders) is still swept at its TTL, and its receipt then reads 'expired-unshown'. Mail mid-claim
    # in claiming/ is being consumed and is skipped.
    $now = [DateTime]::UtcNow
    $horizon = $now.AddHours($WithinHours)
    $here = (Get-Location).Path
    $boxNorm = ConvertTo-BoxKeyPath -Path (Resolve-BoxPath -Path $here)
    $raised = @{}
    $receiptDir = Join-Path $root 'receipts'
    $near = @()
    $beyond = 0
    $undated = 0
    $boxRoot = Join-Path $root 'box'
    $boxDirs = if (Test-Path -LiteralPath $boxRoot) { @(Get-ChildItem -LiteralPath $boxRoot -Directory -EA SilentlyContinue) } else { @() }
    foreach ($d in $boxDirs) {
        # Read only once this box holds mail of ours, which most boxes do not.
        $shownStems = $null
        foreach ($row in @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'inbox')) {
            # A name this channel did not mint is never shown by the drain, so it is not mail at all.
            $parts = Split-MailFileName -Name (Split-Path $row.File -Leaf)
            if (-not $parts -or $null -eq $row.Message) { continue }
            if (-not (Test-SentFromHere -Message $row.Message -BoxNorm $boxNorm -Raised $raised)) { continue }
            if ($null -eq $shownStems) {
                $shownStems = [System.Collections.Generic.HashSet[string]]::new(
                    [string[]]@(Get-BoxShownMarkerStems -Root $root -Key $d.Name), [StringComparer]::OrdinalIgnoreCase)
            }
            $held = $shownStems.Contains($parts.Stem) -or
                (Test-Path -LiteralPath (Join-Path $receiptDir "$($parts.Stem).json"))
            $exp = ConvertTo-ExpiringUtc $row.Message.expiresUtc
            if ($null -eq $exp) { $undated++; continue }
            if ($exp -gt $horizon) { $beyond++; continue }
            # Not $to: PowerShell names are case-insensitive, so that is the [string]$To parameter, and
            # assigning the to block to it coerces the object to text.
            $addressee = $row.Message.to
            $near += [pscustomobject]@{
                Id          = $parts.Stem
                ToBox       = $d.Name
                ToCwd       = if ($addressee) { [string]$addressee.cwd } else { '' }
                ToSessionId = if ($addressee) { [string]$addressee.sessionId } else { '' }
                Kind        = [string]$row.Message.kind
                ExpiresUtc  = $exp.ToString('o')
                MinutesLeft = [int][Math]::Floor(($exp - $now).TotalMinutes)
                PastTtl     = ($exp -lt $now)
                Held        = $held
            }
        }
    }
    $near = @($near | Sort-Object ExpiresUtc)
    if ($Json) {
        ([pscustomobject]@{
                Worktree = $here; WithinHours = $WithinHours; Near = $near
                BeyondWindow = $beyond; Undated = $undated
                MailRoot = $root; AsOfUtc = $now.ToString('o')
            } | ConvertTo-Json -Depth 5) | Write-Output
        exit 0
    }
    Write-Host ""
    Write-Host "Mail sent from $here, still in an inbox (not consumed), expiring within $WithinHours h (as of $($now.ToString('o'))):"
    if ($near.Count -eq 0) { Write-Host "  (none)" }
    foreach ($n in $near) {
        $when = if ($n.PastTtl) { "PAST ITS TTL; a drain of that box, if one ever runs, sweeps it as expired-unshown" }
        else { "expires in $($n.MinutesLeft) min" }
        $state = if ($n.Held) { "  shown but HELD, not consumed; still swept at its TTL" } else { "  not yet shown" }
        $sid = if ($n.ToSessionId) { "  only for session $(Get-PrintableField $n.ToSessionId 80)" } else { '' }
        Write-Host ("  {0}  ->  {1}  {2}{3}{4}" -f $n.Id, (Get-PrintableField $n.ToCwd), $when, $state, $sid)
    }
    Write-Host "  $beyond more expire later than that; $undated carry an expiry this script did not write, or none."
    Write-Host "  The recipient may be idle: an idle seat runs no drain. Re-send by another channel, or"
    Write-Host "  re-send with a longer -TtlMinutes, if the hand-off still matters. A sender field is"
    Write-Host "  whatever the writer chose, so a row here is a claim, not provenance."
    Write-Host ""
    exit 0
}

if ($List) {
    $boxes = @()
    $boxRoot = Join-Path $root 'box'
    if (Test-Path -LiteralPath $boxRoot) {
        foreach ($d in @(Get-ChildItem -LiteralPath $boxRoot -Directory -EA SilentlyContinue)) {
            $boxes += [pscustomobject]@{
                Key      = $d.Name
                Inbox    = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'inbox').Count
                Seen     = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'seen').Count
                Done     = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'done').Count
                # EXPIRY IS OTHERWISE VISIBLE FOR ONE TURN AND THEN GONE (BACKLOG #1228). The drain
                # sweeps a message past its TTL into expired/ and says so at most once, in the render
                # of the turn that swept it, and only if that drain emits output. After that the
                # sender's 'expired-unshown' receipt names it to a sender who reads that file, while
                # both counts above stay whole. A message
                # that expired unshown is the one outcome this channel most needs to be able to
                # report, so it must be countable after the fact and not only as it happens.
                Expired  = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'expired').Count
                # A claim mid-flight and a claim whose owner died are different facts, and neither is
                # visible from inbox/seen alone -- a claimed message is in NEITHER.
                Claiming = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'claiming').Count
                Stranded = @(Get-BoxMessages -Root $root -Key $d.Name -Sub 'stranded').Count
                # Shown-and-held: in the inbox, already displayed to some session, awaiting that
                # session's next turn boundary. Invisible from inbox/seen alone, exactly as claiming/
                # and stranded/ are.
                Shown    = (Get-BoxShownCount -Root $root -Key $d.Name)
                AsOfUtc  = [DateTime]::UtcNow.ToString('o')
            }
        }
    }
    if ($Json) { ($boxes | ConvertTo-Json -Depth 4 -AsArray) | Write-Output; exit 0 }
    Write-Host ""
    Write-Host "Mail boxes under $root  (as of $([DateTime]::UtcNow.ToString('o')))"
    if ($boxes.Count -eq 0) { Write-Host "  (none)" }
    foreach ($b in $boxes) {
        Write-Host ("  {0,-52} inbox={1} shown={2} seen={3} done={4} claiming={5} stranded={6} expired={7}" -f `
                $b.Key, $b.Inbox, $b.Shown, $b.Seen, $b.Done, $b.Claiming, $b.Stranded, $b.Expired)
    }
    Write-Host ""
    exit 0
}

# -Status (default): this worktree's own box.
$here = (Get-Location).Path
# The box the drain reads from here: a subdirectory is raised to its worktree root (BACKLOG #7581).
$boxPath = Resolve-BoxPath -Path $here
$key = ConvertTo-BoxKey -Path $boxPath
# The box under the old path-only key, read only. The drain moves the inbox names this channel
# minted into $key, so only those are counted as waiting; claiming/ and stranded/ stay where they are,
# and are counted here because no sweep of this box reaches them.
$legacyKey = ConvertTo-LegacyBoxKey -Path $boxPath
# Every older key the drain reads from here, which for a subdirectory includes its own pre-#7581 key,
# so a claimed or stranded message left there is still counted.
$legacyInbox = 0; $legacyClaiming = 0; $legacyStranded = 0
$oldKeys = @(Get-BoxReadKeys -Path $here -Resolved $boxPath)
foreach ($oldKey in $oldKeys) {
    $legacyInbox += @(Get-BoxMessages -Root $root -Key $oldKey -Sub 'inbox' |
            Where-Object { Split-MailFileName -Name (Split-Path $_.File -Leaf) }).Count
    $legacyClaiming += @(Get-BoxMessages -Root $root -Key $oldKey -Sub 'claiming').Count
    $legacyStranded += @(Get-BoxMessages -Root $root -Key $oldKey -Sub 'stranded').Count
}
$inbox = @(Get-BoxMessages -Root $root -Key $key -Sub 'inbox')
$seen = @(Get-BoxMessages -Root $root -Key $key -Sub 'seen')
$claiming = @(Get-BoxMessages -Root $root -Key $key -Sub 'claiming')
$stranded = @(Get-BoxMessages -Root $root -Key $key -Sub 'stranded')
# See the note in the -List block: without this, a swept message is nameable only during the turn that
# swept it, and silence afterwards is indistinguishable from nothing having expired.
$expired = @(Get-BoxMessages -Root $root -Key $key -Sub 'expired')
# SHOWING IS NOT CONSUMING, so "Undelivered: <inbox count>" would be a lie. The drain renders mail at
# SessionStart and LEAVES IT IN THE INBOX, consuming it only at that session's next turn boundary --
# see docs/SESSION-MAIL.md, "Showing is not consuming". Counting held mail as undelivered would put the
# defect this whole channel exists to make visible ("queued is not delivered") back at the reporting
# layer, one rung up.
$shownHeld = Get-BoxShownCount -Root $root -Key $key

# What the NEXT drain will actually show. A sender who queues twenty messages otherwise sees twenty
# queued and has no way to learn that four drains will pass before the last one is read -- which would
# give "queued is not delivered" a second, undocumented failure mode.
#
# This is an ESTIMATE and deliberately errs low. The drain measures body bytes AFTER sanitising to
# ASCII and collapsing whitespace runs, which can only shrink a body, so counting raw characters here
# over-states the cost and therefore under-states how many will fit. "At least N" is the honest form.
$fits = 0
$runningBytes = 0
foreach ($row in $inbox) {
    if ($fits -ge $MAIL_CAP_MESSAGES) { break }
    $b = if ($row.Message -and $row.Message.body) { [string]$row.Message.body } else { '' }
    $cost = [Math]::Min($b.Length, $MAIL_CAP_BODY_BYTES)
    if (($runningBytes + $cost) -gt $MAIL_CAP_TOTAL_BYTES) { break }
    $runningBytes += $cost
    $fits++
}

if ($Json) {
    ([pscustomobject]@{
            Worktree = $here; Key = $key; Inbox = $inbox.Count; Seen = $seen.Count
            ShownHeld = $shownHeld
            Claiming = $claiming.Count; Stranded = $stranded.Count
            Expired = $expired.Count
            NextDrainShowsAtLeast = $fits
            LegacyKey = $legacyKey; OldKeys = $oldKeys; LegacyInbox = $legacyInbox
            LegacyClaiming = $legacyClaiming; LegacyStranded = $legacyStranded
            MailRoot = $root; AsOfUtc = [DateTime]::UtcNow.ToString('o')
        } | ConvertTo-Json -Depth 4) | Write-Output
    exit 0
}
Write-Host ""
Write-Host "This worktree: $here"
Write-Host "Box key:       $key"
Write-Host "In the inbox:  $($inbox.Count), of which $shownHeld have already been shown to a session and are"
Write-Host "               held until its next turn boundary.  Consumed into seen/: $($seen.Count)"
Write-Host "               (Held is a MARKER count: one message shown to two sessions carries two markers,"
Write-Host "               so it can exceed the inbox count. Duplicate display is accepted; loss is not.)"
Write-Host "               Held mail is consumed at that session's next turn boundary. While the OFF switch"
Write-Host "               is present nothing is shown OR consumed, so held mail is consumed at the first"
Write-Host "               turn boundary after OFF is removed."
# NextDrainShowsAtLeast keeps its meaning deliberately: this runs in a worktree and cannot know which
# session will read next, and a session that has not been shown the mail is shown all of it.
Write-Host ("Next drain shows: at least {0} of {1} (caps: {2} messages / {3} bytes); {4} deferred to later drains." -f `
        $fits, $inbox.Count, $MAIL_CAP_MESSAGES, $MAIL_CAP_TOTAL_BYTES, [Math]::Max(0, $inbox.Count - $fits))
Write-Host "In flight:     $($claiming.Count) claimed by a drain that has not finished"
# CORRECTED (BACKLOG #1386): this said NOBODY WAS TOLD, silent to the sender and to the recipient.
# Since BACKLOG #1228 that is not always so; what each end is told is stated in the lines below.
Write-Host "Expired:       $($expired.Count) swept past their TTL before they were consumed. This box's session"
Write-Host "               is told a swept id only if the sweeping drain emits output, as at least a"
Write-Host "               drain that shows mail or one at SessionStart does. The sender learns from the"
Write-Host "               'expired-unshown' receipt, when that write succeeds."
Write-Host "Sent mail:     this view is mail sent TO you. For your own sent mail still in an inbox near"
Write-Host "               its TTL, run mail.ps1 -Expiring."
if ($legacyInbox + $legacyClaiming + $legacyStranded -gt 0) {
    Write-Host "Legacy box:    $($oldKeys -join ', '), the older keys (path-only, or this subdirectory's own)."
    Write-Host "               $legacyInbox waiting, which each drain tries to move into this box; a count"
    Write-Host "               that does not fall means a move is failing. $legacyClaiming claimed and"
    Write-Host "               $legacyStranded stranded there, which nothing moves: read them under"
    Write-Host "               box\<key>\ by hand."
}
Write-Host "As of:         $([DateTime]::UtcNow.ToString('o'))"

if ($stranded.Count -gt 0) {
    # STRANDED IS THE ON-DISK RESIDUE OF A CLAIMER THAT DIED MID-DELIVERY, and it is reported here
    # rather than only in one drain's transient output: a fact that exists solely inside a turn that
    # has ended is a fact nobody can act on, which is the observability failure this file's rule 1
    # exists to prevent. These are NEVER re-queued -- a crash after the injection but before the
    # receipt is indistinguishable from a crash before the injection, so re-queueing would risk
    # showing a message twice while asserting it was never shown. Recovery is a human decision.
    $receiptDir = Join-Path $root 'receipts'
    Write-Host ""
    Write-Host "STRANDED: $($stranded.Count) message(s) claimed by a session that died before finishing." -ForegroundColor Yellow
    foreach ($row in $stranded) {
        $name = Split-Path $row.File -Leaf
        $parts = Split-MailFileName -Name $name
        if (-not $parts) {
            Write-Host ("  {0}  [name not minted by this channel -- left alone]" -f $name)
            continue
        }
        # The token in a stranded name belongs to the SWEEPER, not to the claimer that died -- the
        # sweep has to mint a fresh one or two sweepers would contend on the same destination. So the
        # owner's liveness is deliberately not reported here: it would describe the wrong process.
        # What matters is answerable without it -- whether a receipt exists for that stem.
        $hasReceipt = Test-Path -LiteralPath (Join-Path $receiptDir "$($parts.Stem).json")
        $shown = if ($hasReceipt) { "SHOWN (receipt exists; only the bookkeeping did not finish)" }
        else { "delivery UNPROVEN (no receipt -- it may or may not have been shown)" }
        Write-Host ("  {0}  {1}" -f $parts.Stem, $shown)
    }
    Write-Host "  Not re-queued, on purpose. Move one back to inbox/ by hand only if you accept it may be shown twice."
}
Write-Host ""
exit 0
