# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Write this session's EPISODE RECORD -- the durable answer to "what was this seat doing" that
    survives the seat's death, its account's exhaustion, and the switch to another account.

.DESCRIPTION
    One record per (worktree, session), at
    <shared root>/seats/<boxKey>/<sessionKey>.json
    The box key hashes this host as well as the worktree path (mail-key.ps1), so the same path on two
    PCs is two seats. Records written before that change sit under ConvertTo-LegacyBoxKey; this
    writer reads one there as its prior and writes only the new key.

    THE SHARED ROOT IS coord-root.ps1's ANSWER, NOT <git-common-dir>/mefor-coord BY HAND. With nothing
    configured the two are the same directory. With MEFOR_COORD_ROOT or root.toml set, the registry
    lives on a share both PCs read, so a seat on one PC can be found from the other
    (docs/COORD-SHARED-ROOT.md). So every record now carries `host`, and a reader on another PC must
    never judge a record by probing a path on its OWN disk. A shared root that does not answer
    REFUSES the CLI verbs and makes the two hook paths write nothing; there is no local fallback,
    because a fallback splits the registry into two that each look complete.

    Dot-sourcing does nothing useful; run it.

        seat.ps1 -Record                      # the hook path: derive everything, write, exit 0
        seat.ps1 -Declare -Seat builder3 -Goal "..." -Done "..." -OutOfScope "..."
        seat.ps1 -Declare -Handoff <path>     # point at the document a replacement should read
        seat.ps1 -Close [-Handback]           # lifecycle closed (handed); a later -Declare -Seat or -Goal reopens it
        seat.ps1 -BumpEpoch                   # mark an account switch; see POOL EPOCH below
        seat.ps1 -ClearHandoff -Box <boxKey> -SessionId <sessionKey>
                                              # clear ANOTHER, dead session's pointer to a deleted file

    WHY A RECORD AND NOT A ROW IN A SHARED FILE. This layer lives inside .git, which is NOT under
    version control -- measured: `git ls-files | grep -c '^\.git/'` returns 0 while the same
    instrument returns 1952 tracked files. So there is no history, no merge, and no conflict
    detection. Two writers on one file is last-write-wins SILENTLY. One file per (worktree, session)
    is what removes the shared-write hazard rather than mitigating it.

    THE READER COMPUTES; THIS ONLY STORES. Roster state, respawn eligibility and the spawn briefing
    are all derived at read time by fleet.ps1. Nothing here stores a verdict, because a verdict
    written now is read after the world moved. What IS stored are facts with the time they were
    taken, which is a different thing and stays true.

    WHY THE HOOK-WRITTEN HALF IS THE LOAD-BEARING HALF. A seat registry was proposed and rejected
    twice on this project, and one of the two grounds was that VOLUNTARY DECLARATION DECAYS TO
    NOTHING. That ground is correct and measured: `ROLE=` adoption in claim notes reached only 8.8
    to 31 percent in two counts. So -Record derives everything it can from git and the harness
    payload and needs no discipline from anyone; -Declare adds intent on top and is expected to be
    missing. fleet.ps1 renders "declared: NONE" with its age as first-class output rather than
    showing a blank field as though it were a fact.

    THREE HARD RULES, each paying for a measured failure on this box.

    1. NEVER MINT A BOX KEY FROM A PATH THAT IS NOT A ROOTED, EXISTING DIRECTORY. mail.ps1:429-450
       records that the unguarded version "silently mints a NEW box that no reader will ever drain",
       and 11 of 29 mailboxes on disk are that residue. A git-resolution failure here is a NO-WRITE
       path, never an empty-string path -- writing to seats/-<hash>/ would be the same defect with a
       new name.

    2. A WRITER THAT DIES MUST NOT DIE SILENTLY. Every failure appends one line to
       seats/.writer-errors.txt, and the hook paths (-Record, -Prompt) still exit 0. Exiting
       non-zero from a Stop hook is its own hazard; leaving no trace is worse than either. The CLI
       verbs (-Declare, -Close, -BumpEpoch, -ClearHandoff) exit non-zero when the worktree or the
       shared root does not resolve and when an error reaches the main catch, because a caller
       waits on each (BACKLOG #7593). A failure caught and recorded part-way through a write, such
       as an unresolved handoff pointer, still lets the verb finish and exit 0. A -Record hook input refused under
       scripts/hooks/_hookinput.ps1's rules is NOT a failure, so it never goes there. It goes to
       stderr and to seats/.writer-refusals.txt in the registry of the checkout this script started
       in, where that checkout and its registry resolve, at most one line per session key and host
       per hour. A -Record run with no -Worktree refuses input itself. seat-record.ps1 resolves the
       worktree itself, says on stdout when it cannot, and then passes its Reason as -Refused, so
       its refusals reach that file too. fleet.ps1 does not read that file.

    3. TOUCH seats/.writer-alive/<boxKey>.txt ON EVERY INVOCATION, including no-op ones. "The writer
       ran" and "the seat had something to say" are different sentences, and a reader that cannot
       separate them reads a disabled writer as an idle fleet. Hooks are disabled silently by
       disableAllHooks, by org policy and by workspace trust, and all three produce exactly the
       observable of a quiet, healthy fleet.

    POOL EPOCH. `configRootLabel` names a CREDENTIAL DIRECTORY, not a Claude account -- two launcher
    scripts on this box point at the same .claude-account-2, and the Desktop runs against ~/.claude
    with CLAUDE_CONFIG_DIR unset regardless of who authenticated. So the label cannot answer "was
    this written before the switch". `poolEpoch` can: a monotonic integer bumped at the switch and
    stamped into every record thereafter, making "before the switch" a recorded fact rather than an
    inference from a directory name.

    WHAT THIS FILE DOES NOT OWN. The box key is mail-key.ps1's (ONE definition, dot-sourced). The
    liveness fence is session-registry.ps1's. Claim state is claim.ps1's and is read, never written.
    Adding a private copy of any of them here would be a second definition, and the copy that drifts
    is the one nobody is testing.
#>
[CmdletBinding(DefaultParameterSetName = 'Record')]
param(
    [Parameter(ParameterSetName = 'Record')][switch]$Record,
    [Parameter(ParameterSetName = 'Declare')][switch]$Declare,
    [Parameter(ParameterSetName = 'Declare')][string]$Seat,
    [Parameter(ParameterSetName = 'Declare')][string]$Goal,
    [Parameter(ParameterSetName = 'Declare')][string]$Done,
    [Parameter(ParameterSetName = 'Declare')][string]$OutOfScope,
    [Parameter(ParameterSetName = 'Declare')][string]$Handoff,
    [Parameter(ParameterSetName = 'Declare')][string]$Predecessor,
    [Parameter(ParameterSetName = 'Declare')][string]$Notes,
    [Parameter(ParameterSetName = 'Close')][switch]$Close,
    [Parameter(ParameterSetName = 'Close')][switch]$Handback,
    [Parameter(ParameterSetName = 'Epoch')][switch]$BumpEpoch,
    # CLEAR A DEAD SESSION'S BROKEN HANDOFF POINTER. Every other path here writes the CALLER's own
    # record, so a seat that died pointing at a deleted file kept fleet.ps1's
    # handoffPointersBroken stop raised forever: its writer never runs again, and nothing else could
    # reach the record. -Box and -SessionId name the TARGET record (its directory and file stem), not
    # the caller. Refusal rules and why each exists: Invoke-ClearHandoff's description.
    [Parameter(ParameterSetName = 'ClearHandoff')][switch]$ClearHandoff,
    [Parameter(ParameterSetName = 'ClearHandoff')][string]$Box,
    # THE HOOK PATH FOR DECLARATION. -Prompt records that a seat was ASKED for a goal and had not
    # given one at that moment. It never invents a goal: a hook cannot know intent, and a goal a
    # machine wrote is not a declaration of anything.
    #
    # It exists because "this seat has no goal" was indistinguishable from "nobody ever asked it
    # for one", and those want opposite responses. Measured 2026-08-18: 1 of 22 episode records
    # carried a goal, with no way to tell whether the other 21 ignored a prompt or never saw one.
    [Parameter(ParameterSetName = 'Prompt')][switch]$Prompt,
    # A seat label the CALLER derived mechanically -- e.g. from the session record's own name.
    # Written only when nothing has been declared, and always with seatSource='derived:caller' so
    # it can never be read as a declaration. A derived label is a measurement; a declaration is a
    # statement of intent, and this file does not let one wear the other's clothes.
    [Parameter(ParameterSetName = 'Prompt')][string]$DerivedSeat,
    # The SessionStart hook input's `source`: startup, resume, clear or compact. On the last three the
    # process and its seat carry on in the same tree under a (possibly) new session id, so the seat
    # lock is handed over to that id when no other live session is in the tree (BACKLOG #2524;
    # scripts/worktree/seat-lock.ps1).
    [Parameter(ParameterSetName = 'Prompt')][string]$Source,
    # The worktree to record. scripts/hooks/seat-record.ps1 passes it on every -Record it does not
    # refuse (-Refused), resolved by the shared session-pin rules, so the payload's cwd is never the
    # hint there. Tests and -Declare from a different cwd pass it too. Derived from the payload cwd
    # or the current directory when absent.
    [string]$Worktree,
    # -Record only: the Reason scripts/hooks/seat-record.ps1 refused the hook input for. Nothing is
    # recorded; the refusal goes to stderr and .writer-refusals.txt (rule 2), as a refusal of this
    # script's own does. Passed rather than re-derived, so the hook's verdict is the one recorded and
    # a second resolution can never turn the refusal into a record somewhere else.
    [Parameter(ParameterSetName = 'Record')][string]$Refused,
    # -Record only: scripts/hooks/seat-record.ps1's verdict that NO SESSION PIN VOUCHES for the
    # -Worktree it passes: the cwd of an unpinned session whose cwd is a worktree of this repository.
    # The hook's comment there says why it records that cwd (BACKLOG #5954, #5961). The record's
    # worktreeSource says so; no reader consults that label yet.
    [Parameter(ParameterSetName = 'Record')][switch]$Unpinned,
    # -Record only: scripts/hooks/seat-record.ps1's verdict that the -Worktree it passes is the LINKED
    # WORKTREE A PLAIN CLI SESSION WAS LAUNCHED IN (CLAUDE_PROJECT_DIR), recorded for an unpinned
    # session whose cwd has left it for another worktree of this repository, or whose cwd rule 4
    # refused (BACKLOG #5961). The record's worktreeSource says so. Wins over -Unpinned, which the
    # hook never passes with it.
    [Parameter(ParameterSetName = 'Record')][switch]$Launched,
    # Precedence for the record's session key, highest first: this parameter, then the hook's stdin
    # payload session_id, then $env:CLAUDE_CODE_SESSION_ID, then the literal 'nosid'. See
    # Get-SessionKey -- the env rung is what keeps a CLI -Declare on the same record as the hooks.
    [string]$SessionId
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# A CLAUDE CODE CLOUD SESSION REACHES NO OTHER SESSION THROUGH THIS SCRIPT: its --git-common-dir is
# the VM's own clone, so a write would "succeed" where nobody reads. CLAUDE.md section 5, "A cloud
# session is a Builder in its own session"; tests/test_coord_cloud_refusal.py holds the copies equal.
# Every write verb is refused except the two hook paths, -Record and -Prompt, which must exit 0 on
# every route; the user-scope Stop hook that drives -Record never loads in a cloud session, and the
# SessionStart hook that drives -Prompt skips it there.
if ($env:CLAUDE_CODE_REMOTE -eq 'true' -and $PSCmdlet.ParameterSetName -notin 'Record', 'Prompt') {
    [Console]::Error.WriteLine('seat.ps1: refused in a Claude Code cloud session (CLAUDE_CODE_REMOTE=true). This VM''s .git/mefor-coord reaches no other session, so nothing was read or recorded.')
    exit 3
}

# The pool epoch marks a CLAUDE account switch. docs/CODEX.md: "Do not use Claude's account-switch or
# pool-epoch commands for a Codex account." bridge.py refuses the literal argument; this also
# refuses any other spelling that reaches seat.ps1 under the bridge (BACKLOG #7594). It keys on
# KORUS_AGENT, which the bridge sets only for its child processes (docs/CODEX.md), so a run from a
# Codex shell outside the bridge is not recognized here. Nothing is read or written.
if ($env:KORUS_AGENT -eq 'codex' -and $BumpEpoch) {
    [Console]::Error.WriteLine('seat.ps1 -BumpEpoch: REFUSED for a Codex session (KORUS_AGENT=codex). The pool epoch marks a Claude account switch; docs/CODEX.md says not to use it for a Codex account. Nothing was read or written.')
    exit 1
}

$SCHEMA = 1
$WRITER = 'seat.ps1/1.0.0'

. "$PSScriptRoot\mail-key.ps1"
# Where the registry lives. One definition, shared by every coordination script; see its header.
. "$PSScriptRoot\coord-root.ps1"

# ---------------------------------------------------------------------------------------------
# Failure recording. Rule 2: nothing below may throw out of this script.
# ---------------------------------------------------------------------------------------------

$script:SeatsDir = $null
$script:SharedRoot = $null

function Write-WriterError {
    param([string]$Stage, [string]$Message)
    # Best-effort by construction: if we cannot even record the failure a hook path must still exit
    # 0, or a broken writer takes the seat's Stop hook down with it.
    try {
        if (-not $script:SeatsDir) { return }
        $f = Join-Path $script:SeatsDir '.writer-errors.txt'
        # Get-CoordHost, the name every shared record carries, not the inherited $env:COMPUTERNAME;
        # -LiteralPath, so a '[' in a shared-root path is not read as a wildcard (BACKLOG #7593).
        # MachineName can throw (mail-claim.ps1 says so); the line must still be written then.
        $hostName = try { Get-CoordHost } catch { $env:COMPUTERNAME }
        $line = "{0}`t{1}`t{2}`t{3}" -f ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')), $hostName, $Stage, ($Message -replace '\s+', ' ')
        Add-Content -LiteralPath $f -Value $line -Encoding utf8 -EA SilentlyContinue
    } catch { }
}

function Set-StartSeatsDir {
    # Point $script:SeatsDir at the registry of the checkout this hook STARTED in, for a -Record
    # whose input named no usable worktree. Mirrors the main path's resolution, the codex-seats
    # branch included. Returns $false, writing nothing, where that checkout or its registry does not
    # resolve. Never throws.
    try {
        $startWt = Resolve-Worktree -Hint $null
        if (-not $startWt) { return $false }
        $startLocal = Get-CoordLocalRoot -From $startWt
        $startRes = Resolve-CoordSharedRoot -From $startWt -LocalRoot $startLocal
        if ($startRes.Error) { return $false }
        $dir = Join-Path $startRes.Path 'seats'
        if ($env:KORUS_AGENT -eq 'codex') {
            $dir = (Resolve-CoordDir -From $startWt -Kind 'codex-seats' -LocalRoot $startLocal).Path
        }
        $null = New-Item -ItemType Directory -Force -Path $dir -EA Stop
        $script:SeatsDir = $dir
        return $true
    } catch { return $false }
}

function Write-WriterRefusal {
    param([string]$SessionKey, [string]$Cwd, [string]$Reason)
    # A refused hook input, recorded where a reader can find it. Never .writer-errors.txt (rule 2).
    # At most one line per session key and host per hour, because an unpinned session is refused on
    # EVERY Stop and one line says as much as a hundred. Only this host's own lines are read, so a
    # line stamped in the future means this host's clock stepped back; it does not count, or the step
    # would silence refusals for hours. The stamp is written and read in the invariant culture: a
    # culture-formatted stamp (fi-FI writes '.' for ':') never parses, and the limit never holds.
    # Columns: UTC time, host, session key, the leaf of the refused cwd with its whitespace collapsed,
    # and the helper's Reason, collapsed the same way, which may quote paths; no payload text beyond
    # the cwd is written.
    try {
        if (-not $script:SeatsDir) { return }
        $f = Join-Path $script:SeatsDir '.writer-refusals.txt'
        $now = [DateTime]::UtcNow
        $inv = [Globalization.CultureInfo]::InvariantCulture
        $stampFmt = 'yyyy-MM-ddTHH:mm:ssZ'
        $hostName = Get-CoordHost
        if (Test-Path -LiteralPath $f -PathType Leaf) {
            foreach ($l in [System.IO.File]::ReadLines($f)) {
                $cols = $l -split "`t"
                if ($cols.Count -lt 3 -or $cols[1] -ne $hostName -or $cols[2] -ne $SessionKey) { continue }
                $at = [DateTime]::MinValue
                $ok = [DateTime]::TryParseExact($cols[0], $stampFmt, $inv,
                    ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal), [ref]$at)
                $age = $now - $at
                if ($ok -and $age -ge [TimeSpan]::Zero -and $age -lt [TimeSpan]::FromHours(1)) { return }
            }
        }
        $leaf = ''
        $trimmed = $Cwd.TrimEnd('\', '/')
        if ($trimmed) { $leaf = (Split-Path -Leaf $trimmed) -replace '\s+', ' ' }
        $why = $Reason -replace '\s+', ' '
        if ($why.Length -gt 300) {
            # Never split a surrogate pair, as the notes cap below (BACKLOG #5764).
            $cut = if ([char]::IsHighSurrogate($why[299])) { 299 } else { 300 }
            $why = $why.Substring(0, $cut)
        }
        $line = "{0}`t{1}`t{2}`t{3}`t{4}" -f $now.ToString($stampFmt, $inv), $hostName, $SessionKey, $leaf, $why
        Add-Content -LiteralPath $f -Value $line -Encoding utf8 -EA SilentlyContinue
    } catch { }
}

function Test-HandoffPointer {
    <#
    .SYNOPSIS
        Re-check a recorded handoff pointer against the file it names, and return the pointer with a
        live verdict beside the recorded values. NEVER throws and NEVER edits what was declared.

    .DESCRIPTION
        A POINTER WAS ONLY EVER CHECKED ONCE, AT -Declare. `unresolved` is set in that one branch and
        no code path anywhere re-reads it, so a pointer that was true when recorded stays reported as
        true forever. Measured 2026-08-22 over every record on disk: THREE pointers exist and TWO ARE
        WRONG.

            nice-payne-4dcee0-26279d9a  6232 bytes recorded, file absent      DANGLING
            lander-5c09c3-6b54f797      6246 bytes recorded, 110001 on disk   DRIFTED
            vigorous-hugle-802758-...   4801 bytes recorded, 4801 on disk     resolves

        THE DRIFTED ONE IS THE WORSE DEFECT AND NOTHING REPORTED IT. A dangling pointer advertises its
        own brokenness -- a reader opens nothing and knows. A drifted one resolves, so fleet.ps1 tells
        an arriving seat "READ THE HANDOFF" for a document it believes is 6 KB and hands them 110 KB,
        and that reads as a working reference for as long as the record survives. This is the same
        shape as the stale-anchor rule in CLAUDE.md section 11: the evidence moved, and the citation
        kept resolving to something.

        RECORDED VALUES ARE NEVER REPAIRED. `path`, `bytes`, `sha256` and `pointedAt` are what the
        declaring seat asserted; overwriting them with today's numbers would erase the drift instead
        of reporting it, turning the instrument into the thing it exists to catch.

        NO RE-HASH ON THIS PATH. The live pointer names a 110,001-byte file and this runs on every
        Stop across every seat; size plus existence separates all three states and costs a stat.
        sha256 is re-taken only under -Declare, where the seat is asserting a new pointer anyway.
    #>
    param($Pointer, [string]$Now)

    # Reads one field off EITHER shape. -Declare builds an ordered hashtable and ConvertFrom-Json
    # hands back a PSCustomObject, and a single -Declare turn runs this over both.
    function Get-PointerField($Obj, [string]$Name) {
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $null
        }
        if ($Obj.PSObject.Properties.Name -contains $Name) { return $Obj.$Name }
        return $null
    }

    $path = [string](Get-PointerField $Pointer 'path')
    if (-not $path) { return $Pointer }

    $out = [ordered]@{
        path      = $path
        bytes     = Get-PointerField $Pointer 'bytes'
        sha256    = Get-PointerField $Pointer 'sha256'
        pointedAt = Get-PointerField $Pointer 'pointedAt'
    }
    # Kept when present. It is the historical fact "this did not resolve the day it was declared",
    # which `state` does not carry and which a reader may still want.
    $wasUnresolved = Get-PointerField $Pointer 'unresolved'
    if ($null -ne $wasUnresolved) { $out['unresolved'] = $wasUnresolved }

    # `unreadable` is the DEFAULT, not an error branch, for the reason session-registry.ps1:241 gives
    # about its own fence: an unevaluated check is not a passed check. A pointer this function could
    # not stat must never fall through reading as one that resolved.
    $state = 'unreadable'
    $bytesNow = $null
    try {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $bytesNow = (Get-Item -LiteralPath $path -EA Stop).Length
            $recorded = $out['bytes']
            $state = if ($null -eq $recorded) { 'resolves' }
                     elseif ([long]$recorded -eq [long]$bytesNow) { 'resolves' }
                     else { 'drifted' }
        } else {
            $state = 'dangling'
        }
    } catch {
        Write-WriterError -Stage 'handoff-recheck' -Message $_.Exception.Message
    }

    $out['state'] = $state
    $out['bytesNow'] = $bytesNow
    $out['checkedAt'] = $Now
    return $out
}

function Invoke-Git {
    # Returns trimmed stdout, or $null when git failed. NEVER throws: a repo in a state git dislikes
    # must degrade one field, not lose the whole record.
    param([string]$Dir, [string[]]$GitArgs)
    try {
        $out = & git -C $Dir @GitArgs 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        if ($null -eq $out) { return '' }
        return ($out -join "`n").Trim()
    } catch { return $null }
}

# ---------------------------------------------------------------------------------------------
# Locate the layer and the worktree.
# ---------------------------------------------------------------------------------------------

function Resolve-Worktree {
    param([string]$Hint)
    $start = if ($Hint) { $Hint } else { (Get-Location).Path }
    if (-not (Test-Path -LiteralPath $start -PathType Container)) { return $null }
    $top = Invoke-Git -Dir $start -GitArgs @('rev-parse', '--show-toplevel')
    if (-not $top) { return $null }
    # Rule 1. A relative or non-existent path must never reach ConvertTo-BoxKey.
    try { $full = (Resolve-Path -LiteralPath $top -EA Stop).Path } catch { return $null }
    if (-not [System.IO.Path]::IsPathRooted($full)) { return $null }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return $null }
    return $full
}

# ---------------------------------------------------------------------------------------------
# Payload (hook stdin) and session identity.
# ---------------------------------------------------------------------------------------------

function Read-HookPayload {
    # Hooks receive JSON on stdin. Absent or unparsable stdin is NORMAL for a manual run and is not
    # an error -- it just means every payload-derived field reports its source as 'absent'.
    # Only Read-RecordHookInput's fallback, where the hook-input helper is absent, reads this way.
    if ([Console]::IsInputRedirected -ne $true) { return $null }
    try {
        $raw = [Console]::In.ReadToEnd()
        if (-not $raw -or -not $raw.Trim()) { return $null }
        return ($raw | ConvertFrom-Json -EA Stop)
    } catch { return $null }
}

function Read-RecordHookInput {
    <#
      The -Record hook input, and which worktree it answers for. Returns
      @{ Payload; Dir = <worktree root or $null>; FromPin = <bool>; HintFromPin = <bool>;
      Reason = <fault or ''>; Fault = <bool> }. HintFromPin says the hook input resolved through
      the session pin, as FromPin does, to -Hint, the worktree seat-record.ps1 passed, which it
      resolves by the same pin rules. A cwd inside the pinned worktree resolves through the cwd.
      A Reason means NO WRITE. Fault marks a Reason that is this writer's own failure (the helper is
      missing or threw) rather than input it refused. A $null Dir means the directory this script runs in.

      Taken as it stood, the payload `cwd` after a `cd` put this session's record in a sibling's box
      or in another repository's registry (BACKLOG #5961). scripts/hooks/_hookinput.ps1's header
      gives the rule this follows instead. It is read -ReadOnly, because a Stop must never write a
      pin.

      Without the helper (a sandbox that copies this script alone), input that names a `cwd` is a
      Reason rather than a fallback to the raw `cwd`, which is the defect. Other input is read as
      before.
    #>
    # The helper is written for the hooks' 'Continue', as mail-drain and seat-unlock run it. Under
    # this script's 'Stop', a non-terminating error inside it (a pin naming an unmapped drive, say)
    # would refuse input the helper itself would answer.
    param([string]$Hint)
    $ErrorActionPreference = 'Continue'
    $helper = Join-Path (Split-Path $PSScriptRoot -Parent) 'hooks/_hookinput.ps1'
    if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) {
        $p = Read-HookPayload
        $why = if ($p -and ($p.PSObject.Properties.Name -contains 'cwd')) { "scripts/hooks/_hookinput.ps1 is missing beside this script, so the hook input's cwd cannot be checked" } else { '' }
        return @{ Payload = $p; Dir = $null; FromPin = $false; HintFromPin = $false; Reason = $why; Fault = [bool]$why }
    }
    try {
        . $helper
        $s = Resolve-CcxHookSession -Text (Read-CcxHookInput) -ReadOnly
    } catch {
        return @{ Payload = $null; Dir = $null; FromPin = $false; HintFromPin = $false; Reason = "the hook-input helper failed ($($_.Exception.Message))"; Fault = $true }
    }
    $fromPin = ($s.Source -eq 'pin')
    $hintFromPin = [bool]($fromPin -and $Hint -and $s.Root -and (Test-CcxSamePath ([string]$s.Root) $Hint))
    return @{ Payload = $s.Payload; Dir = $s.Root; FromPin = $fromPin; HintFromPin = $hintFromPin; Reason = [string]$s.Reason; Fault = $false }
}

function Get-SessionKey {
    param($Payload, [string]$Override)
    $sid = $null
    $src = $null
    if ($Override) { $sid = $Override; $src = 'param' }
    elseif ($Payload -and ($Payload.PSObject.Properties.Name -contains 'session_id')) {
        $sid = [string]$Payload.session_id; $src = 'payload'
    }
    elseif ($env:KORUS_AGENT -eq 'codex' -and $env:KORUS_SESSION_ID) {
        $sid = $env:KORUS_SESSION_ID; $src = 'codex-env'
    }
    elseif ($env:CLAUDE_CODE_SESSION_ID) {
        # THE CLI PATH, AND IT IS THE ONE THE BANNER TELLS EVERY SEAT TO RUN. The two hooks read
        # session_id off their stdin payload and pass it as -SessionId; a person or agent typing
        # `-Declare -Seat x -Goal "..."` has no payload and no id to type, so before this fell to
        # 'nosid' -- and the DECLARATION, which is the whole point of the CLI path, landed in a
        # record attributable to no session.
        #
        # Measured 2026-08-21 across the live seats directory: 18 of 21 declarations sat in
        # nosid.json while the session-keyed record written by the hooks in the SAME BOX read
        # seat=null, goal=null. fleet.ps1 rendered each of those boxes twice -- once declared and
        # once NOT-DECLARED -- and nothing reported a problem, because both records were valid.
        # That is the hollow-record failure CLAUDE.md section 5 exists to prevent, arriving one
        # layer further in: the schema was fed, and what fed it could not be joined to a session.
        #
        # The variable is authoritative rather than a guess: on this session the SessionStart hook
        # wrote its record with sessionIdSource='param' carrying the id from its payload, and
        # $env:CLAUDE_CODE_SESSION_ID held THE SAME VALUE. Env is deliberately ranked BELOW the
        # payload so a hook holding the real thing always wins.
        #
        # NOT CLAUDE_CODE_HOST_SESSION_ID, which is a different namespace -- it carries the
        # `local_`-prefixed id the session-management MCP addresses, and keying records on it
        # would silently split every box in two all over again.
        $sid = [string]$env:CLAUDE_CODE_SESSION_ID; $src = 'env'
    }

    if (-not $sid) {
        # THE LITERAL STRING, NOT nosid-<pid>. A hook runs as a pwsh CHILD whose pid changes every
        # turn (presence.ps1 Get-SelfPids states this), so keying on pid would mint roughly one
        # record per turn -- about 60 identical files for a 30-turn session, and a reader would see
        # 60 seats where there is one.
        return @{ Key = 'nosid'; Id = $null; Source = 'absent' }
    }
    if ($env:KORUS_AGENT -eq 'codex') { $sid = "codex-$sid" }
    $clean = $sid -replace '[^A-Za-z0-9._-]', '-'
    if ($clean.Length -gt 80) { $clean = $clean.Substring(0, 80) }
    return @{ Key = $clean; Id = $sid; Source = $src }
}

function Get-ConfigRootLabel {
    if ($env:KORUS_AGENT -eq 'codex') {
        return @{ Label = 'codex'; Source = 'agent-transport' }
    }
    # Deliberately NOT a fallback to 'default'. Measured: .claude-account-3 and -4 hold zero session
    # records against 22 and 229 transcripts, so the session-join route provably fails there, and a
    # wrong label is worse than an honest 'unknown' -- it would attribute a record to a pool it never
    # billed.
    if ($env:CLAUDE_CONFIG_DIR) {
        return @{ Label = (Split-Path $env:CLAUDE_CONFIG_DIR -Leaf); Source = 'env' }
    }
    return @{ Label = 'unknown'; Source = 'unknown' }
}

function Get-PoolEpoch {
    # An absent file is epoch 1. A file that is present but unreadable or not an integer is ALSO 1
    # here, because the record paths stamp poolEpoch on every write, -Record included, and rule 2
    # forbids a hook path dying over it. -Strict is for -BumpEpoch, which must throw instead: a bump
    # from a silent 1 would write 2 over an epoch that may be far higher, and every record after it
    # would read as written before a switch it followed (BACKLOG #7594).
    param([string]$SeatsDir, [switch]$Strict)
    $f = Join-Path $SeatsDir '.pool-epoch'
    # Test-Path answers false on an I/O or permission error too, so -Strict decides absence only from
    # the read's own FileNotFoundException.
    if (-not $Strict -and -not (Test-Path -LiteralPath $f)) { return 1 }
    $why = 'it holds no whole number; write the correct epoch into it by hand'
    try {
        # The expansion, not a [string] cast: an empty file emits nothing, and the cast keeps that null.
        $v = "$(Read-CoordText $f)".Trim()
        if ($v -match '\A[0-9]+\z') { return [int]$v }
    } catch {
        if ((Get-CoordInnerException $_.Exception) -is [System.IO.FileNotFoundException]) { return 1 }
        $why = $_.Exception.Message
    }
    if ($Strict) { throw "the pool epoch file $f could not be read, so it was not bumped: $why" }
    return 1
}

function Invoke-PoolEpochBump {
    # One read-modify-write under a mutex, replaced atomically. Without the mutex two bumps that read
    # the same N both write N+1 and one switch is lost (BACKLOG #7594). The mutex is a file created
    # exclusively BESIDE .pool-epoch, on the shared root, so it serializes bumps from either PC;
    # lock.ps1's Enter-CoordLock anchors to this checkout's own git dir and would not. Like that one,
    # it retries a taken name and never steals: on timeout it names the lock and its holder line.
    # Access denied (a name still pending deletion, or a real denial) fails at once, loudly.
    param([string]$SeatsDir, [int]$TimeoutSeconds = 10)
    $f = Join-Path $SeatsDir '.pool-epoch'
    $lock = "$f.lock"
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try {
            $fs = [System.IO.File]::Open($lock, [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            break
        } catch [System.IO.IOException] {
            # Only a name that is taken is contention (lock.ps1's rule): a full disk or a bad path
            # fails at once rather than being reported, after the wait, as a wedged holder.
            $io = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
            if ($env:OS -eq 'Windows_NT' -and ($io.HResult -band 0xFFFF) -notin 0x50, 0x20) { throw }
            if ($clock.Elapsed.TotalSeconds -gt $TimeoutSeconds) {
                $held = '(unreadable)'
                try { $held = "$(Read-CoordText $lock)".Trim() } catch { }
                throw "timed out after ${TimeoutSeconds}s waiting for $lock (held by: $held), so the pool epoch was not bumped. Not stealing it; if that bump is not running, delete it by hand."
            }
            Start-Sleep -Milliseconds 200
        }
    }
    $tmp = $null
    try {
        $who = [System.Text.Encoding]::UTF8.GetBytes("pid=$PID host=$([Environment]::MachineName) at=$([DateTime]::UtcNow.ToString('o'))")
        $fs.Write($who, 0, $who.Length)
        $fs.Dispose()
        $next = (Get-PoolEpoch -SeatsDir $SeatsDir -Strict) + 1
        $tmp = Join-Path $SeatsDir ('.pool-epoch.' + [guid]::NewGuid().ToString('n') + '.tmp')
        Set-Content -LiteralPath $tmp -Value ([string]$next) -Encoding utf8 -EA Stop
        Move-CoordFileReplace -Source $tmp -Destination $f -ReplaceReadOnly
        $tmp = $null
        return $next
    } finally {
        try { $fs.Dispose() } catch { }
        if ($tmp) { Remove-Item -LiteralPath $tmp -Force -EA SilentlyContinue }
        try { Remove-Item -LiteralPath $lock -Force -EA Stop }
        catch { [System.Console]::Error.WriteLine("seat.ps1 -BumpEpoch: WARNING: could not remove the mutex $lock, so every later bump will wait on it and time out. Delete it by hand: $($_.Exception.Message)") }
    }
}

# ---------------------------------------------------------------------------------------------
# Git-derived facts. Every one is a fact with a time, never a verdict.
# ---------------------------------------------------------------------------------------------

function Read-GitRaw {
    # A git command's stdout, verbatim and untrimmed, or $null when git failed. NEVER throws, like
    # Invoke-Git. A Process rather than `& git` because -z paths are raw UTF-8, and `&` would decode
    # them with the console's code page and record a non-ASCII name as mojibake.
    param([string]$Dir, [string[]]$GitArgs)
    $proc = $null
    try {
        # Resolved through PATH first: a bare 'git' here would let CreateProcess search the current
        # directory, so a git.exe in the worktree being recorded could run.
        $gitExe = (Get-Command git -CommandType Application -EA Stop | Select-Object -First 1).Source
        $psi = [System.Diagnostics.ProcessStartInfo]::new($gitExe)
        foreach ($a in @('-C', $Dir) + $GitArgs) { $psi.ArgumentList.Add($a) }
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $proc = [System.Diagnostics.Process]::Start($psi)
        # Drained asynchronously so a full stderr pipe cannot deadlock the stdout read.
        $proc.BeginErrorReadLine()
        $out = $proc.StandardOutput.ReadToEnd()
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) { return $null }
        return $out
    } catch { return $null }
    finally { if ($proc) { $proc.Dispose() } }
}

function Read-GitStatusZ {
    # `git status --porcelain -z`, verbatim, or $null when git failed.
    # --no-optional-locks: this runs on every Stop, beside a seat that may be committing here.
    param([string]$Dir)
    return Read-GitRaw -Dir $Dir -GitArgs @('--no-optional-locks', 'status', '--porcelain', '-z')
}

function Split-GitZ {
    # The NUL-separated names a -z read returns. -z stops git escaping control and non-ASCII
    # characters, and these names are printed into a successor's briefing, so a control character
    # in one, a newline above all, becomes '?' rather than a line of its own. Only control
    # characters: a pathspec '?' matches one byte, and a format or separator character (a soft
    # hyphen, a zero-width space) is several in UTF-8, so replacing those would record a name no
    # file has. A C1 control is two bytes and is still replaced, so such a name is not matched.
    param([string]$Text)
    return @($Text.Split([char]0, [System.StringSplitOptions]::RemoveEmptyEntries) -replace '\p{Cc}', '?')
}

function Get-GitFacts {
    param([string]$Wt)

    $branch = Invoke-Git -Dir $Wt -GitArgs @('rev-parse', '--abbrev-ref', 'HEAD')
    $tip = Invoke-Git -Dir $Wt -GitArgs @('rev-parse', 'HEAD')
    $upstream = Invoke-Git -Dir $Wt -GitArgs @('rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}')

    # NO-UPSTREAM is rendered distinctly from 0 by the reader. Measured: 29 of 40 sampled worktrees
    # have no upstream, so collapsing the two would report "nothing unpushed" for the majority case
    # where the true answer is "nobody has looked".
    $base = if ($upstream) { $upstream } else { 'origin/main' }
    $unpushed = $null
    $cnt = Invoke-Git -Dir $Wt -GitArgs @('rev-list', '--count', "$base..HEAD")
    if ($null -ne $cnt -and $cnt -match '\A[0-9]+\z') {
        $unpushed = [ordered]@{ count = [int]$cnt; base = $base }
    }

    $mergeBase = Invoke-Git -Dir $Wt -GitArgs @('merge-base', 'origin/main', 'HEAD')

    # touchedPaths exists so the reader's landed probe can never run UNSCOPED. An unscoped whole-tree
    # diff against origin/main is non-empty for branches that ARE landed by content -- measured up to
    # 583 files -- so a probe without a pathspec answers a different question than the one asked.
    #
    # -z because without it git quotes and octal-escapes a name holding a non-ASCII letter, and
    # Invoke-Git's Trim eats a leading space of the first name, so the record named a path that does
    # not exist (BACKLOG #5874). The trailing `--` keeps a file named HEAD from making the revision
    # ambiguous, which git refuses and this would record as nothing touched. --no-renames so a rename
    # records the path it deletes as well as the one it adds, whatever diff.renames says.
    $touched = @()
    if ($mergeBase) {
        $t = Read-GitRaw -Dir $Wt -GitArgs @('diff', '--name-only', '--no-renames', '-z', $mergeBase, 'HEAD', '--')
        if ($t) { $touched = @(Split-GitZ $t) }
    }

    # TRACKED AND UNTRACKED ARE SEPARATED ON PURPOSE, and the separation is load-bearing.
    #
    # MEASURED, on this script's own first real run: `git stash create` returned EMPTY while two brand
    # new files sat in the tree. It captures TRACKED modifications only -- there is no -u -- so the
    # single most valuable thing to rescue, a file that exists nowhere but that working directory, is
    # exactly what it does not cover. A record that stored a null stash and a dirty count would have
    # told a replacement seat "nothing to recover" about the very work it was replacing.
    #
    # So: the stash covers tracked edits, untracked paths are listed by name, and the reader states
    # plainly that no git object holds them. Promising a recovery that cannot be delivered is worse
    # than reporting the gap.
    $trackedPaths = @()
    $untrackedPaths = @()
    #
    # NOT THROUGH Invoke-Git, whose Trim would eat the leading space of a first ` M` entry and shift
    # the column-3 slice one character into the path (BACKLOG #5874). -z also gives each path
    # unquoted, so a space or a non-ASCII letter is recorded as the file's name. A control character
    # is not: Split-GitZ records it as '?'.
    $st = Read-GitStatusZ -Dir $Wt
    # $null is a failed read and '' is a clean tree. The record keeps them apart, with null counts
    # and statusKnown false (BACKLOG #5875).
    $statusKnown = $null -ne $st
    if ($st) {
        $entries = @(Split-GitZ $st)
        for ($i = 0; $i -lt $entries.Count; $i++) {
            $entry = $entries[$i]
            if ($entry.Length -lt 4) { continue }
            $p = $entry.Substring(3)
            if ($entry.StartsWith('??')) { $untrackedPaths += $p } else { $trackedPaths += $p }
            # A rename or copy is `XY new`, then its source as a token of its own. One change, so
            # one path: the new name, which is where the content now is.
            if ($entry.Substring(0, 2) -cmatch '[RC]') { $i++ }
        }
    }

    # `git stash create` builds a commit object WITHOUT touching the working tree or the stash ref,
    # so it cannot disturb a seat that may still be using the checkout.
    $stash = $null
    if ($trackedPaths.Count -gt 0) {
        $s = Invoke-Git -Dir $Wt -GitArgs @('stash', 'create')
        if ($s) { $stash = $s }
    }
    $dirtyPaths = @($trackedPaths) + @($untrackedPaths)

    return [ordered]@{
        branch    = $branch
        upstream  = $upstream
        tip       = $tip
        mergeBase = $mergeBase
        touched   = $touched
        unpushed  = $unpushed
        dirty     = [ordered]@{
            statusKnown    = $statusKnown
            count          = if ($statusKnown) { $dirtyPaths.Count } else { $null }
            # Still arrays when the read failed: fleet.ps1 iterates `untracked`.
            paths          = @($dirtyPaths | Select-Object -First 200)
            trackedCount   = if ($statusKnown) { $trackedPaths.Count } else { $null }
            untrackedCount = if ($statusKnown) { $untrackedPaths.Count } else { $null }
            # Named, not counted: a replacement seat has to copy these by hand.
            untracked      = @($untrackedPaths | Select-Object -First 200)
        }
        stashSha  = $stash
        # What the stash actually covers, so the reader never over-promises recovery.
        stashCovers = if (-not $statusKnown) { 'unknown' } elseif ($stash) { 'tracked-only' } elseif ($untrackedPaths.Count -gt 0) { 'nothing-untracked-only' } else { 'nothing-clean' }
    }
}

# A WORKTREE PATH OUTLIVES THE SESSION THAT OCCUPIED IT, so matching on path alone over-attributes
# across episodes. Measured on the FIRST record this script ever wrote: 18 backlog allocations
# resolved to the writing worktree, the oldest claimed EIGHT DAYS EARLIER on a different branch by a
# different session that had occupied the same directory. A replacement seat handed those as "yours"
# would try to rehome ledger numbers belonging to work that finished last week.
#
# So every claim and allocation carries an ATTRIBUTION rather than being silently included or
# silently dropped. Dropping would be worse: an inherited allocation still sits in this worktree and
# a human may still need to deal with it. The reader renders the two groups separately.
#
# STAMPS STAY TYPED UNTIL THEY ARE COMPARED (BACKLOG #5875). ConvertFrom-Json turns an ISO stamp into
# a [datetime] whose Kind holds the zone, and a [string] cast then drops it: a UTC wall clock came
# back as local time, hours off. -DateKind String would avoid that but needs pwsh 7.5, and on an
# older one the readers' `catch { continue }` would silently drop every record, so this reads the
# Kind instead, which works on any version.
function ConvertTo-StampInstant {
    # The instant a stamp names, or $null when it names none. A stamp with no zone is $null rather
    # than assumed local, because the shared root is read from PCs in different zones.
    param($Value)
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return $null }
        return [DateTimeOffset]::new($Value.ToUniversalTime())
    }
    $text = [string]$Value
    # Anchored to a time, or the year of a date like 11-22-2026 would read as a -20:26 offset.
    if ($text -notmatch 'T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})\s*\z') { return $null }
    $parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($text, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$parsed)) {
        return $parsed
    }
    return $null
}

function Get-Attribution {
    # Deliberately untyped: a [string] parameter would coerce a [datetime] before this body runs.
    param($At, $EpisodeStart)
    $atInstant = ConvertTo-StampInstant $At
    $startInstant = ConvertTo-StampInstant $EpisodeStart
    if ($null -eq $atInstant -or $null -eq $startInstant) { return 'unknown' }
    if ($atInstant -ge $startInstant) { return 'this-episode' }
    return 'worktree-inherited'
}

function Read-RegistryEntry {
    # A claim or allocation file's JSON object, or $null for anything else. One bad file must cost
    # only its own entry: under StrictMode, reading a member of an empty, null, array or scalar
    # document throws, and outside a per-file try that lost the whole seat record (BACKLOG #5875).
    # -NoEnumerate keeps a one-element array from passing as the object inside it.
    param([string]$Path)
    try { $j = Read-CoordText $Path | ConvertFrom-Json -NoEnumerate -EA Stop } catch { return $null }
    if ($j -is [System.Management.Automation.PSCustomObject]) { return $j }
    return $null
}

function Select-EntryValue {
    # The first named field holding a non-null value. Indexing Properties, unlike projecting .Name,
    # stays safe on an object with no members.
    param($Entry, [string[]]$Names)
    foreach ($n in $Names) {
        $p = $Entry.PSObject.Properties[$n]
        if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    }
    return $null
}

function Select-EntryStamp {
    # The first named field holding a stamp that names an instant. With none, the first non-null
    # value, so the record still shows what the file said and attribution reads it as unknown.
    param($Entry, [string[]]$Names)
    foreach ($n in $Names) {
        $v = Select-EntryValue $Entry @($n)
        if ($null -ne (ConvertTo-StampInstant $v)) { return $v }
    }
    return Select-EntryValue $Entry $Names
}

function Get-ClaimsFor {
    param([string]$Dir, [string]$Wt, $EpisodeStart)
    # Claims are claim.ps1's to write. This reads them and attributes by holder worktree only.
    $out = @()
    if (-not $Dir -or -not (Test-Path -LiteralPath $Dir)) { return $out }
    $dir = $Dir
    $norm = $Wt.TrimEnd('\', '/').ToLowerInvariant() -replace '/', '\'
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.json -EA SilentlyContinue)) {
        $j = Read-RegistryEntry $f.FullName
        if ($null -eq $j) { continue }
        $holder = [string](Select-EntryValue $j @('worktree', 'holderWorktree', 'cwd'))
        if (-not $holder) { continue }
        # A claim taken on another machine names a path on THAT machine's disk. The same path string
        # here is a different tree, so the claim is not this one's (docs/COORD-SHARED-ROOT.md).
        if (-not (Test-CoordRecordIsHere $j)) { continue }
        $hnorm = $holder.TrimEnd('\', '/').ToLowerInvariant() -replace '/', '\'
        if ($hnorm -ne $norm) { continue }
        # `claimed` is the field claim.ps1 writes; the others are older or foreign shapes.
        $claimFields = @('claimed', 'claimedAt', 'at', 'created')
        $out += [ordered]@{
            key         = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)
            claimedAt   = (Select-EntryStamp $j $claimFields)
            # `claimed` never moves when a later session re-takes the claim; `refreshed` does, and
            # a claim this episode re-asserted is this episode's.
            attribution = (Get-Attribution -At (Select-EntryStamp $j (@('refreshed') + $claimFields)) -EpisodeStart $EpisodeStart)
        }
    }
    return $out
}

function Get-AllocationsFor {
    param([string]$Dir, [string]$Wt, $EpisodeStart)
    $out = @()
    if (-not $Dir -or -not (Test-Path -LiteralPath $Dir)) { return $out }
    $dir = $Dir
    $norm = $Wt.TrimEnd('\', '/').ToLowerInvariant() -replace '/', '\'
    foreach ($kindDir in @(Get-ChildItem -LiteralPath $dir -Directory -EA SilentlyContinue)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $kindDir.FullName -Filter *.json -EA SilentlyContinue)) {
            $j = Read-RegistryEntry $f.FullName
            if ($null -eq $j) { continue }
            $aw = [string](Select-EntryValue $j @('worktree', 'allocWorktree', 'cwd'))
            if (-not $aw) { continue }
            # Same reason as Get-ClaimsFor: another machine's allocation at this path is not this tree's.
            if (-not (Test-CoordRecordIsHere $j)) { continue }
            if ((($aw.TrimEnd('\', '/').ToLowerInvariant()) -replace '/', '\') -ne $norm) { continue }
            $at = Select-EntryStamp $j @('claimed', 'allocatedAt', 'at')
            $branchValue = Select-EntryValue $j @('branch')
            $out += [ordered]@{
                kind          = $kindDir.Name
                number        = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)
                allocWorktree = $aw
                allocatedAt   = $at
                allocBranch   = if ($null -ne $branchValue) { [string]$branchValue } else { $null }
                attribution   = (Get-Attribution -At $at -EpisodeStart $EpisodeStart)
            }
        }
    }
    return $out
}

# ---------------------------------------------------------------------------------------------
# Atomic write.
# ---------------------------------------------------------------------------------------------

function Resolve-SeatAgainstRoster {
    <#
    .SYNOPSIS
        Resolve a declared seat label against docs/roles/seats.json. Never throws, never refuses.

    .DESCRIPTION
        WHY THIS EXISTS. This script wrote whatever -Seat it was handed straight into the record,
        with no idea what the roster said. Measured 2026-09-10: a session declared `-Seat manager`
        while that label was NOT in the roster at all, and the script accepted it and wrote a record
        that renders on the fleet board as a live seat. Nothing reported a problem, because the
        record was valid -- the same hollow-record shape as the nosid failure above, one field over.

        THE CASE THAT MADE IT URGENT is the opposite one. With the Console RETIRED (BACKLOG #1529),
        `-Seat console` would record a retired seat silently, while role-card-inject.ps1 is LOUD
        about exactly that label. Two paths reading one roster, one of them blind, is how a reader
        ends up holding a seat the working agreement does not run.

        IT RECORDS EITHER WAY AND NEVER REFUSES, and that is deliberate rather than lax. An
        undeclared seat renders as UNDECLARED to every other session, so refusing a declaration
        trades a readable-but-odd record for NO record. A label may also legitimately be a spelling
        nobody has added to the alias map yet. So this warns and records; it does not gate.

        THE VERDICT IS ADDITIVE. `seat` keeps the verbatim label, because fleet.ps1 and every other
        reader keys on it. `seatCanonical` and `seatRosterVerdict` are new fields beside it, so a
        reader that has never heard of them is unaffected.
    #>
    param([string] $Label)

    $out = [pscustomobject]@{
        Canonical = $null
        Verdict   = 'no-roster'
        Message   = $null
    }
    if ([string]::IsNullOrWhiteSpace($Label)) { $out.Verdict = 'none'; return $out }

    try {
        $repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
        $seatsPath = Join-Path $repoRoot 'docs/roles/seats.json'
        if (-not (Test-Path -LiteralPath $seatsPath)) { return $out }
        $seats = Get-Content -LiteralPath $seatsPath -Raw | ConvertFrom-Json
        $lower = $Label.Trim().ToLowerInvariant()
        $liveList = ($seats.live -join ', ')

        if ($seats.live -contains $lower) {
            $out.Canonical = $lower; $out.Verdict = 'live'; return $out
        }
        if ((Get-RosterMapKeys $seats.aliases) -contains $lower) {
            $out.Canonical = $seats.aliases.$lower; $out.Verdict = 'alias'; return $out
        }
        if ((Get-RosterMapKeys $seats.retired) -contains $lower) {
            $out.Verdict = 'retired'
            $out.Message = @"
[seat] DECLARED A RETIRED SEAT: '$Label'. The record was written anyway -- no record is worse than
an odd one -- but the roster says this seat does not run here:

$($seats.retired.$lower)

Re-declare with a live seat, which overwrites this one:

    pwsh -NoProfile -File scripts\coord\seat.ps1 -Declare -Seat <seat> -Goal "<one line>"

Live seats: $liveList.
"@
            return $out
        }
        if (((Get-RosterMapKeys $seats) -contains 'elsewhere') -and
            ((Get-RosterMapKeys $seats.elsewhere) -contains $lower)) {
            $out.Verdict = 'elsewhere'
            $out.Message = @"
[seat] '$Label' IS NOT A SEAT IN THIS REPOSITORY. The record was written anyway.

$($seats.elsewhere.$lower)

This is a roster difference, not a typo and not a retirement. Live seats: $liveList.
"@
            return $out
        }

        $out.Verdict = 'unknown'
        $out.Message = @"
[seat] '$Label' MATCHES NO SEAT IN THE ROSTER. The record was written anyway, and it will render on
the fleet board as if this were a real seat.

Live seats: $liveList.
If '$Label' is a spelling of one of those, add it to the aliases map in docs/roles/seats.json.
"@
        return $out
    }
    catch {
        # A roster this script cannot read must not cost a session its declaration.
        $out.Verdict = 'roster-unreadable'
        return $out
    }
}

function Get-RosterMapKeys {
    <#
      .SYNOPSIS
        Key names of a seats.json map. An EMPTY ARRAY for a map that is empty, null, or absent.

      .DESCRIPTION
        WHY THIS EXISTS, MEASURED 2026-09-16. Under `Set-StrictMode -Version Latest`,
        `$map.PSObject.Properties.Name` THROWS on a map with no members -- "The property 'Name'
        cannot be found on this object" -- because projecting `.Name` over an empty property
        collection has nothing to project from. A non-empty map of the same shape works, so the
        expression reads as correct until the day a map empties.

        WHAT THAT COST. The roster resolver wraps its whole read in one catch, and that catch
        cannot tell "this JSON is unreadable" from "this JSON is readable and one map is empty".
        So emptying a single map demoted EVERY verdict to `roster-unreadable` and the warning
        this script exists to print vanished -- silently, with a zero exit and an empty stderr.
        A declaration of a nonsense seat looked exactly like a declaration of a good one.

        The rule that follows: never project a member over a ConvertFrom-Json map directly. Ask
        this function, which answers the same question for an empty map as for a full one.
    #>
    param($Map)
    if ($null -eq $Map) { return @() }
    return @($Map.PSObject.Properties | ForEach-Object { $_.Name })
}

function Write-RecordAtomic {
    param([string]$Path, $Object)
    $dir = Split-Path $Path -Parent
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    # Temp file in the SAME directory: a rename across volumes is a copy, and a copy is not atomic.
    # A unique temp: two writers of one record (a heartbeat and a declare) must not share one, or
    # the second rename finds its source already gone.
    $tmp = Join-Path $dir ('.' + [System.IO.Path]::GetFileName($Path) + '.' + [guid]::NewGuid().ToString('n') + '.tmp')
    $json = $Object | ConvertTo-Json -Depth 8
    Set-Content -LiteralPath $tmp -Value $json -Encoding utf8 -EA Stop
    # One atomic rename, retried on an SMB sharing violation (coord-root.ps1). Not Move-Item -Force,
    # which deletes first, so a reader could find the record missing.
    try { Move-CoordFileReplace -Source $tmp -Destination $Path -ReplaceReadOnly }
    catch { Remove-Item -LiteralPath $tmp -Force -EA SilentlyContinue; throw }
}

# ---------------------------------------------------------------------------------------------
# -ClearHandoff: the one path that writes a record belonging to ANOTHER session.
# ---------------------------------------------------------------------------------------------

function Invoke-ClearHandoff {
    <#
    .SYNOPSIS
        Null a dead session's handoff pointer whose file is gone. Returns the exit code: 0 cleared,
        1 refused. Refusals go to stderr and NEVER to .writer-errors.txt, which fleet.ps1 reads as an
        error log -- a correct refusal is not a writer failure.

    .DESCRIPTION
        WHY THIS EXISTS. A pointer goes dangling when the file it names is deleted, usually with the
        worktree that held it. The seat that declared it is dead, so its own -Record never runs
        again and nothing else here writes another session's record. fleet.ps1 then carries
        handoffPointersBroken as a stop condition for as long as the record survives. Measured
        2026-10-02: 2 of 6 pointers, one in a box whose worktree no longer exists.

        IT REFUSES ANYTHING IT CANNOT PROVE, because it writes under a seat that cannot object:
          - the record is missing or unreadable, or carries no pointer;
          - ANYTHING exists at the pointer's path. A drifted pointer still reaches a document, and
            fleet.ps1 does not count drift as broken (BACKLOG #1372);
          - the path cannot be evaluated: not fully qualified, its drive or share root is
            unreachable, or its nearest existing ancestor cannot be listed. Test-Path answers
            false rather than throwing for all three, and unevaluated is not dangling;
          - the record is a Codex seat. Claude's registry cannot fence one, so every Codex
            session would read as a registry miss;
          - the liveness fence is unavailable, the record has no sessionId to fence, any registry
            file is unreadable, or the lookup throws;
          - the fence reads anything but DEAD, STALE or a clean miss. It is an ALLOW-list, so a
            state added to session-registry.ps1 later is refused until someone decides about it.
            A live seat repairs its own pointer with -Declare; another session must not race it.
        A clean registry miss is allowed. session-registry.ps1 says a miss alone must not authorise
        a destructive act; here the second signal is the missing file, the unreadable-file veto
        covers a registry record caught mid-write, and the act erases nothing, because the whole
        prior pointer is kept in handoffClears. The normal write path carries handoffClears
        forward, so a later -Record on the same record does not drop the audit trail.

        IT NEVER NEEDS THE TARGET'S WORKTREE, so a box whose worktree was removed still clears.

        EVERY OTHER FIELD IS LEFT EXACTLY AS IT WAS, `asOf` and `writes` included. Bumping `asOf`
        would make a dead record read as fresh to fleet.ps1's age and SUPERSEDED rules. Dates are
        parsed with -DateKind String so a round trip cannot rewrite their format.
    #>
    param([string]$SeatsDir, [string]$TargetBox, [string]$TargetSession, $Caller, [string]$CallerBox)

    function Refuse([string]$Why) {
        [System.Console]::Error.WriteLine("seat.ps1 -ClearHandoff: REFUSED: $Why")
        return 1
    }

    # A key that starts with a dot is refused as well: `..` passes the character class and would
    # step out of the seats directory, and `.writer-alive` is not a box.
    foreach ($pair in @(@('-Box', $TargetBox), @('-SessionId', $TargetSession))) {
        if (-not $pair[1] -or $pair[1] -notmatch '^[A-Za-z0-9._-]+$' -or $pair[1].StartsWith('.')) {
            return (Refuse "$($pair[0]) '$($pair[1])' must match ^[A-Za-z0-9._-]+$ and not start with a dot.")
        }
    }

    # -DateKind arrived in pwsh 7.5. Without it the parse below fails and reads as a bad record.
    if ($PSVersionTable.PSVersion -lt [version]'7.5') {
        return (Refuse "needs pwsh 7.5 or later for ConvertFrom-Json -DateKind; this is $($PSVersionTable.PSVersion).")
    }
    if ($env:KORUS_AGENT -eq 'codex' -or $TargetSession.StartsWith('codex-')) {
        return (Refuse "$TargetBox/$TargetSession is a Codex seat, and Claude's session registry cannot fence one.")
    }

    $recPath = Join-Path (Join-Path $SeatsDir $TargetBox) "$TargetSession.json"
    if (-not (Test-Path -LiteralPath $recPath -PathType Leaf)) {
        return (Refuse "no record at $recPath.")
    }
    try {
        $rec = Read-CoordText $recPath | ConvertFrom-Json -DateKind String -EA Stop
    } catch {
        return (Refuse "record at $recPath is unreadable: $($_.Exception.Message)")
    }
    if ($null -eq $rec -or $rec -isnot [System.Management.Automation.PSCustomObject]) {
        return (Refuse "record at $recPath is not a JSON object.")
    }
    $names = @(Get-RosterMapKeys $rec)

    # A RECORD FROM ANOTHER PC IS NOT CHECKABLE HERE. Its pointer names a path on that PC's disk, so
    # Test-Path below would read it as missing and clear a pointer that still resolves where it was
    # written. docs/COORD-SHARED-ROOT.md, "The bug a plain path change would ship".
    if (-not (Test-CoordRecordIsHere $rec)) {
        return (Refuse "record $TargetBox/$TargetSession was written on $(Get-CoordRecordHost $rec), not $(Get-CoordHost). Its pointer is not checkable here; clear it from $(Get-CoordRecordHost $rec).")
    }

    $prior = if ($names -contains 'handoff') { $rec.handoff } else { $null }
    $ptrPath = $null
    # Get-RosterMapKeys, never `.Properties.Name`: under StrictMode that projection throws on an
    # object with no members, and its description records the measurement.
    if ($prior -and ((Get-RosterMapKeys $prior) -contains 'path')) { $ptrPath = [string]$prior.path }
    if (-not $ptrPath) { return (Refuse "record $TargetBox/$TargetSession carries no handoff pointer.") }

    # Test-Path answers $false, not an error, for a path it could not reach. So before its false is
    # read as MISSING, prove the answer could have been true: the path is fully qualified (not
    # `C:foo` or `\foo`, which resolve against the caller), its drive or share root answers, and the
    # nearest ancestor that exists can be listed. Any failure is UNEVALUATED, never dangling.
    try {
        if (-not [System.IO.Path]::IsPathFullyQualified($ptrPath)) { throw "the path is not fully qualified" }
        $full = [System.IO.Path]::GetFullPath($ptrPath)
        $root = [System.IO.Path]::GetPathRoot($full)
        if (-not $root -or -not (Test-Path -LiteralPath $root -EA Stop)) { throw "its root '$root' does not answer" }
        $exists = Test-Path -LiteralPath $full -EA Stop
        if (-not $exists) {
            $anc = Split-Path -Parent $full
            while ($anc -and -not (Test-Path -LiteralPath $anc -PathType Container -EA Stop)) { $anc = Split-Path -Parent $anc }
            if (-not $anc) { throw "no ancestor of the path exists" }
            # Throws on access denied, which is the case Test-Path would have hidden.
            [void][System.IO.Directory]::EnumerateFileSystemEntries($anc).GetEnumerator().MoveNext()
        }
    } catch {
        return (Refuse "the pointer '$ptrPath' cannot be evaluated: $($_.Exception.Message)")
    }
    if ($exists) {
        return (Refuse "the pointer's file still exists at '$ptrPath'. Only a pointer to a missing file is cleared; a drifted one still reaches a document.")
    }

    $sid = if ($names -contains 'sessionId') { [string]$rec.sessionId } else { '' }
    if (-not $sid) { return (Refuse "record $TargetBox/$TargetSession has no sessionId, so its session cannot be fenced.") }

    try {
        . "$PSScriptRoot\session-registry.ps1"
        $roots = @(Get-ClaudeConfigRoots)
        if ($roots.Count -eq 0) {
            return (Refuse "the liveness fence is unavailable: no config root under '$env:USERPROFILE' holds a sessions directory.")
        }
        # A registry file caught mid-write parses to nothing, and Get-SessionLiveness skips it. That
        # file may be the very session being fenced, so ANY unreadable one vetoes the clear.
        $bad = @(Get-SessionRecords -IncludeUnreadable | Where-Object { $_.Unreadable })
        if ($bad.Count -gt 0) {
            return (Refuse "$($bad.Count) session registry file(s) cannot be read, so the fence is incomplete; first: $($bad[0].File) ($($bad[0].Error)).")
        }
        # The seat's worktree scopes the veto by records that name no session to this tree.
        $l = Get-SessionLiveness -SessionId $sid -Worktree $(if ($names -contains 'worktree') { [string]$rec.worktree } else { '' })
    } catch {
        return (Refuse "the liveness lookup for session $sid failed: $($_.Exception.Message)")
    }
    $cleanMiss = (-not $l.Found) -and $l.State -eq 'UNKNOWN'
    if (-not ($cleanMiss -or $l.State -in @('DEAD', 'STALE'))) {
        return (Refuse "session $sid reads $($l.State) ($($l.Detail)). Only DEAD, STALE or no registry record is cleared; a live seat repairs its own pointer with -Declare.")
    }

    $entry = [ordered]@{
        clearedAt           = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        clearedBySessionId  = $Caller.Id
        clearedBySessionKey = $Caller.Key
        clearedByBox        = $CallerBox
        writerVersion       = $WRITER
        fenceState          = $l.State
        fenceDetail         = $l.Detail
        priorPointer        = $prior
    }
    $clears = @()
    if ($names -contains 'handoffClears' -and $null -ne $rec.handoffClears) { $clears = @($rec.handoffClears) }
    $clears += [pscustomobject]$entry

    $rec.handoff = $null
    if ($names -contains 'handoffClears') { $rec.handoffClears = $clears }
    else { $rec | Add-Member -NotePropertyName 'handoffClears' -NotePropertyValue $clears }

    try {
        Write-RecordAtomic -Path $recPath -Object $rec
    } catch {
        return (Refuse "the write to $recPath failed: $($_.Exception.Message)")
    }
    Write-Host "cleared handoff pointer on $TargetBox/$TargetSession (was '$ptrPath'; fence $($l.State))"
    return 0
}

function Get-SeatLockMode {
    # A SessionStart from /clear, /resume or /compact continues a seat already in this tree.
    if ($Source -in @('clear', 'resume', 'compact')) { return 'handover' }
    return 'arrive'
}

function Invoke-SeatWorktreeLock {
    <#
    .SYNOPSIS
        Lock this seat's worktree (BACKLOG #2524). Returns the line a CLI verb prints. Never throws.

    .DESCRIPTION
        Why, and the rules, are scripts/worktree/worktree-audit.ps1's and seat-lock.ps1's headers.
        It runs on -Prompt (SessionStart, -Mode arrive or handover) and -Declare (-Mode relabel,
        which never creates a lock), and on -Prompt also when the shared registry is
        down: the lock is local git state, so an outage must not leave a session unlocked. Not on
        -Record; seat-lock.ps1's header says why.
        A copy of this script with no seat-lock.ps1 beside it (a test sandbox that copies seat.ps1
        alone) says so and records nothing: the lock is not this record's to fail.
    #>
    param([string]$Wt, [string]$Seat, [string]$SessionKey, [switch]$KeepLabel, [string]$Mode = 'arrive')
    $lib = Join-Path (Split-Path -Parent $PSScriptRoot) 'worktree\seat-lock.ps1'
    if (-not (Test-Path -LiteralPath $lib -PathType Leaf)) {
        return 'worktree lock: not attempted (scripts/worktree/seat-lock.ps1 is missing beside this script)'
    }
    try {
        . $lib
        $lock = Set-SeatWorktreeLock -Worktree $Wt -Seat $Seat -SessionKey $SessionKey -KeepLabel:$KeepLabel -Mode $Mode
        if ($lock.Action -eq 'failed') { Write-WriterError -Stage 'worktree-lock' -Message $lock.Detail }
        return "worktree lock: $($lock.Action)$(if ($lock.Detail) { " ($($lock.Detail))" })"
    }
    catch {
        Write-WriterError -Stage 'worktree-lock' -Message $_.Exception.Message
        return "worktree lock: failed ($($_.Exception.Message))"
    }
}

# ---------------------------------------------------------------------------------------------
# Main. Everything is wrapped: rule 2 says a hook path exits 0 whatever happens.
# ---------------------------------------------------------------------------------------------

$exit = 0
try {
    $payload = $null
    $wtHint = $Worktree
    $script:WorktreeSource = 'git rev-parse --show-toplevel'
    $hookFault = ''
    if ($Record) {
        $hookIn = Read-RecordHookInput -Hint $wtHint
        $payload = $hookIn.Payload
        # A refusal is the hook's (-Refused), or, with no -Worktree, this script's own Reason.
        $refusal = if ($Refused) { $Refused } elseif (-not $wtHint) { [string]$hookIn.Reason } else { '' }
        if ($refusal) {
            # Rule 1 again: input this cannot vouch for names no worktree, so NO RECORD, and exit 0.
            # Refused input is not a writer failure, so it NEVER goes to .writer-errors.txt, which
            # fleet.ps1 counts as failures (the same rule Invoke-ClearHandoff states); it goes to
            # .writer-refusals.txt (rule 2), rate-limited per session key and host. No .writer-alive
            # heartbeat: it is keyed by this session's box, and refused input names no box to key it
            # by. Both files go to the registry of the checkout this script started in, where that
            # checkout and its registry resolve.
            $why = "the hook input was refused, so nothing was recorded: $refusal"
            [System.Console]::Error.WriteLine("seat.ps1: $why")
            if (Set-StartSeatsDir) {
                # A missing or throwing helper IS a writer failure, and rule 2 wants a line, even
                # when the hook refused first.
                if ($hookIn.Fault) { Write-WriterError -Stage 'hook-input' -Message "nothing was recorded: $($hookIn.Reason)" }
                if ($Refused -or -not $hookIn.Fault) {
                    $cwd = ''
                    if ($payload -and $payload.PSObject.Properties['cwd']) { $cwd = [string]$payload.PSObject.Properties['cwd'].Value }
                    Write-WriterRefusal -SessionKey (Get-SessionKey -Payload $payload -Override $SessionId).Key -Cwd $cwd -Reason $refusal
                }
            }
            exit 0
        }
        if (-not $wtHint) {
            $wtHint = $hookIn.Dir
            if ($hookIn.FromPin) { $script:WorktreeSource = 'session pin (scripts/hooks/_hookinput.ps1)' }
        }
        else {
            if ($hookIn.Fault) {
                # The caller named the worktree, so it is still recorded, but this script's own helper
                # failed, which rule 2 wants on record once the registry resolves below.
                $hookFault = "the hook input could not be checked, recorded at -Worktree as passed: $($hookIn.Reason)"
            }
            if ($Launched) {
                # The hook's verdict, as for -Unpinned below; see -Launched.
                $script:WorktreeSource = 'session launch worktree, unpinned: CLAUDE_PROJECT_DIR (scripts/hooks/seat-record.ps1)'
            }
            elseif ($Unpinned) {
                # The hook's verdict, passed rather than re-derived; see -Unpinned. Checked before the
                # pin, so a fault in this script's own second read cannot drop it.
                $script:WorktreeSource = 'hook cwd, unpinned: no session pin vouches for it (scripts/hooks/seat-record.ps1)'
            }
            elseif ($hookIn.HintFromPin) {
                # seat-record.ps1 passes -Worktree resolved by the same pin rules, so a -Worktree the
                # session pin also names came from that pin.
                $script:WorktreeSource = 'session pin (scripts/hooks/_hookinput.ps1)'
            }
        }
    }
    $wt = Resolve-Worktree -Hint $wtHint

    if (-not $wt) {
        # Rule 1: no worktree, no key, NO WRITE. There is nowhere legitimate to record this, so it
        # goes to stderr, and a hook path still exits 0.
        Write-Error "seat.ps1: could not resolve a rooted existing worktree; nothing written." -EA Continue
        # Every CLI verb (-Declare, -Close, -BumpEpoch, -ClearHandoff) is a writer its caller waits
        # on, so it is told it did nothing (BACKLOG #7593). Only the hook paths exit 0.
        exit ([int]($PSCmdlet.ParameterSetName -notin 'Record', 'Prompt'))
    }

    # ONE git call and ONE probe of the shared root. seats/, claims/, alloc/ and handoffs/ all sit on
    # it by the resolver's contract, so each is joined to it rather than probed again on every Stop.
    $localRoot = Get-CoordLocalRoot -From $wt
    $seatsRes = Resolve-CoordSharedRoot -From $wt -LocalRoot $localRoot
    if ($seatsRes.Error) {
        # The hook paths (-Record, -Prompt) must exit 0 and must not block a turn, so they write
        # nothing and say why on stderr. Every CLI verb is a writer the caller is waiting on, so it
        # REFUSES, naming the cause. Neither falls back to the local root: a local fallback would
        # put this seat in a registry the other PC never reads, while reporting success.
        if ($PSCmdlet.ParameterSetName -in 'Record', 'Prompt') {
            # The lock is local; it does not wait on the share. No seat is known here, so an existing
            # lock of this session's keeps its label.
            if ($Prompt) { $null = Invoke-SeatWorktreeLock -Wt $wt -SessionKey (Get-SessionKey -Payload $payload -Override $SessionId).Key -KeepLabel -Mode (Get-SeatLockMode) }
            [System.Console]::Error.WriteLine("seat.ps1: the shared seat registry did not resolve, so nothing was recorded: $($seatsRes.Error)")
            exit 0
        }
        [System.Console]::Error.WriteLine("seat.ps1: REFUSED: the shared seat registry did not resolve, so nothing was written: $($seatsRes.Error)")
        exit 1
    }
    $script:SharedRoot = $seatsRes.Path

    $script:SeatsDir = Join-Path $script:SharedRoot 'seats'
    # Claude's process inventory cannot establish Codex liveness. Keep its inputs unchanged.
    # codex-seats/ is not a shared kind, so the resolver keeps it on the LOCAL root.
    if ($env:KORUS_AGENT -eq 'codex') {
        $script:SeatsDir = (Resolve-CoordDir -From $wt -Kind 'codex-seats' -LocalRoot $localRoot).Path
    }
    if (-not (Test-Path -LiteralPath $script:SeatsDir)) {
        New-Item -ItemType Directory -Path $script:SeatsDir -Force | Out-Null
    }
    if ($hookFault) { Write-WriterError -Stage 'hook-input' -Message $hookFault }

    # The mail keyer's own step (BACKLOG #7581); a toplevel comes back unchanged.
    $boxPath = Resolve-BoxPath -Path $wt
    $boxKey = ConvertTo-BoxKey -Path $boxPath

    # Rule 3. BEFORE any early return, so a no-op invocation still proves the writer ran.
    try {
        $aliveDir = Join-Path $script:SeatsDir '.writer-alive'
        if (-not (Test-Path -LiteralPath $aliveDir)) { New-Item -ItemType Directory -Path $aliveDir -Force | Out-Null }
        # Temp then rename (BACKLOG #7594): Set-Content in place truncates first, so a reader could
        # find the heartbeat empty. A failure is still only recorded, never fatal (rule 2).
        $alive = Join-Path $aliveDir "$boxKey.txt"
        $aliveTmp = Join-Path $aliveDir (".$boxKey.txt." + [guid]::NewGuid().ToString('n') + '.tmp')
        try {
            Set-Content -LiteralPath $aliveTmp -Value ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) -Encoding utf8 -EA Stop
            Move-CoordFileReplace -Source $aliveTmp -Destination $alive -ReplaceReadOnly
        } catch { Remove-Item -LiteralPath $aliveTmp -Force -EA SilentlyContinue; throw }
    } catch { Write-WriterError -Stage 'writer-alive' -Message $_.Exception.Message }

    if ($BumpEpoch) {
        # A throw here reaches the catch below, which exits non-zero for this CLI verb.
        $next = Invoke-PoolEpochBump -SeatsDir $script:SeatsDir
        Write-Host "pool epoch is now $next"
        exit 0
    }

    if ($ClearHandoff) {
        # The CALLER's identity, for the audit entry. -SessionId names the TARGET on this path, so it
        # is deliberately not passed as the override here.
        $code = 1
        try {
            $caller = Get-SessionKey -Payload $null -Override $null
            $code = Invoke-ClearHandoff -SeatsDir $script:SeatsDir -TargetBox $Box -TargetSession $SessionId `
                -Caller $caller -CallerBox $boxKey
        } catch {
            [System.Console]::Error.WriteLine("seat.ps1 -ClearHandoff: REFUSED: $($_.Exception.Message)")
            $code = 1
        }
        exit $code
    }

    $sk = Get-SessionKey -Payload $payload -Override $SessionId
    $recPath = Join-Path (Join-Path $script:SeatsDir $boxKey) ("$($sk.Key).json")

    # Read the prior record so -Declare and -Close amend rather than truncate, and so `writes` and
    # the declared half survive a -Record that knows nothing about them.
    #
    # THE BOX KEY HASHES THE HOST TOO (docs/COORD-SHARED-ROOT.md, step 4). A session that began before
    # that change has its record under the old path-only key, and a copy of this script older than the
    # change (one worktree's branch, while the hook runs the primary's) may still write there. So the
    # prior is whichever of the two records was written LAST, and the record is then written ONLY under
    # the new key. A legacy record from another host shares this path but is that PC's seat, so it is
    # never adopted.
    $prior = $null
    $legacyPath = Join-Path (Join-Path $script:SeatsDir (ConvertTo-LegacyBoxKey -Path $boxPath)) ("$($sk.Key).json")
    $priors = @()
    foreach ($p in @($recPath, $legacyPath)) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            $one = Read-CoordText $p | ConvertFrom-Json -EA Stop
            if ($p -ne $recPath -and -not (Test-CoordRecordIsHere $one)) { continue }
            # By what the RECORD says, never by file time: a copy or a host stamp moves the file time.
            # ConvertFrom-Json may hand asOf back as a [datetime]; compare instants, not culture text.
            $at = [datetime]::MinValue
            if ($one.PSObject.Properties.Name -contains 'asOf' -and $one.asOf) {
                $at = if ($one.asOf -is [datetime]) { $one.asOf.ToUniversalTime() }
                      else { [datetime]::Parse([string]$one.asOf, [cultureinfo]::InvariantCulture,
                              [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal) }
            }
            $n = if ($one.PSObject.Properties.Name -contains 'writes') { [int]$one.writes } else { 0 }
            $priors += [pscustomobject]@{ Rec = $one; At = $at; Writes = $n }
        } catch { Write-WriterError -Stage 'read-prior' -Message $_.Exception.Message }
    }
    if ($priors.Count -gt 0) {
        $prior = ($priors | Sort-Object At, Writes -Descending | Select-Object -First 1).Rec
    }

    function Prior([string]$Name, $Default) {
        if ($prior -and ($prior.PSObject.Properties.Name -contains $Name)) { return $prior.$Name }
        return $Default
    }

    # Invariant: this becomes the episode start, and a culture's own calendar would write another
    # year here (th-TH writes 2569 for 2026), which every later comparison would then believe.
    $now = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    $g = Get-GitFacts -Wt $wt
    $cr = Get-ConfigRootLabel

    $lifecycle = Prior 'lifecycle' 'open'
    $lifecycleAt = Prior 'lifecycleAt' $now
    # Its own field because -Close moves lifecycleAt: measured against that stamp, a handback would
    # call every claim of the closing episode inherited, which is the case attribution exists for.
    #
    # Three cases do not simply carry it (BACKLOG #5875):
    # - An ended `nosid` record is shared by whoever writes next, and no id tells them apart, so its
    #   close is the boundary. The cost: a closer's own later nosid pass reads its claims as inherited.
    # - An ended record with no start (an older writer drops the field) has only a close stamp, which
    #   is not when the episode began, so the start is null and attribution says unknown.
    # - An open record with no start still holds its first stamp in lifecycleAt.
    $priorEnded = $lifecycle -in 'closed', 'handed'
    $priorStart = Prior 'episodeStart' $null
    $episodeStart = if ($priorEnded -and $sk.Key -eq 'nosid') { $lifecycleAt }
                    elseif ($null -ne $priorStart) { $priorStart }
                    elseif ($priorEnded) { $null }
                    else { $lifecycleAt }
    # A DECLARATION ON AN ENDED RECORD REOPENS IT. Before this only -Close ever moved lifecycle, so a
    # session resumed after its own -Close kept reading closed, and announce-session.ps1 hid it from
    # every peer while it worked. Only a declaration of intent (-Seat or -Goal) reopens: one that
    # only sets a pointer, such as a handed seat fixing its -Handoff path, is not evidence the work
    # resumed, and reopening it would hide the HANDED state its successor is respawned from.
    # The episode is the one computed above, so a named session keeps its own pre-close claims, and
    # one with no recorded start stays unknown rather than calling them inherited. A nosid record
    # starts at the close; where that stamp names no instant, the declaration itself is the start.
    # -Record never reopens: the Stop hook fires on a closed session's last turn too.
    if ($Declare -and $priorEnded -and ($Seat -or $Goal)) {
        if ($sk.Key -eq 'nosid' -and $null -eq (ConvertTo-StampInstant $episodeStart)) {
            $episodeStart = if ($null -ne (ConvertTo-StampInstant $lifecycleAt)) { $lifecycleAt } else { $now }
        } elseif ($null -eq $episodeStart) {
            # UNKNOWN AS A VALUE, NOT A NULL. The next -Record sees an open record, and an open record
            # with a null start takes lifecycleAt -- here the reopen, not the episode's start -- so a
            # null would read this session's pre-close claims as inherited one pass later. That pass
            # may be an older copy of this script (the hook runs the primary checkout's). Every
            # version since 77aa7278dae (BACKLOG #5875) carries a non-null start on an open record
            # unchanged, and Get-Attribution reads a start that names no instant as unknown. An
            # older writer that reads this record drops the field and attributes claims against
            # lifecycleAt, here the reopen stamp, and the next pass pins the start to that stamp.
            $episodeStart = 'unknown'
        }
        $lifecycle = 'open'
        $lifecycleAt = $now
    }
    if ($Close) {
        $lifecycle = if ($Handback) { 'handed' } else { 'closed' }
        $lifecycleAt = $now
    }

    $handoffObj = Prior 'handoff' $null
    if ($Declare -and $Handoff) {
        # A BARE FILENAME IS WHAT CALLERS ACTUALLY PASS, AND IT COULD NEVER RESOLVE. Test-Path on a
        # relative path resolves against the CALLER's cwd, which is a worktree, never the handoffs
        # directory -- so the pointer was stored unresolved and the seat was told nothing, because
        # Write-WriterError goes to a file. Measured: ALL 17 lines ever written to .writer-errors.txt
        # are this one failure, and 2 of the 32 live pointers name a file that exists and is reported
        # as missing. The skill documents "-Handoff needs an ABSOLUTE path" and four seats walked
        # past that sentence inside twenty minutes on 2026-08-24; this seat made it five on 08-27.
        # Prose was doing a mechanism's job.
        #
        # The as-given test still runs FIRST, so an absolute path and a genuinely relative one both
        # behave exactly as before. This only adds a fallback for the shape that had no working
        # meaning at all.
        if (-not (Test-Path -LiteralPath $Handoff) -and -not [System.IO.Path]::IsPathRooted($Handoff)) {
            # handoffs/ is a shared kind, so it sits on the shared root even when this is a Codex
            # seat whose own records are local.
            $hoDir = Join-Path $script:SharedRoot 'handoffs'
            $cand = Join-Path $hoDir $Handoff
            if (Test-Path -LiteralPath $cand -PathType Leaf) { $Handoff = $cand }
        }
        if (Test-Path -LiteralPath $Handoff) {
            $hi = Get-Item -LiteralPath $Handoff
            $handoffObj = [ordered]@{
                path      = $hi.FullName
                bytes     = $hi.Length
                sha256    = (Get-FileHash -LiteralPath $hi.FullName -Algorithm SHA256).Hash
                pointedAt = $now
            }
        } else {
            # A pointer that does not resolve is recorded AS not resolving. Measured: a live claim
            # note already points at a handoff filename that no longer exists, and nothing reported
            # it because nothing validates a pointer.
            $handoffObj = [ordered]@{ path = $Handoff; bytes = $null; sha256 = $null; pointedAt = $now; unresolved = $true }
            Write-WriterError -Stage 'handoff-pointer' -Message "declared handoff does not exist: $Handoff"
        }
    }
    # ON EVERY INVOCATION, INCLUDING -Record. Rule 3 above keeps "the writer ran" separate from "the
    # seat had something to say"; this is the same separation for the pointer. A seat that declares a
    # handoff and then works for six hours has a pointer whose truth was established once, at the
    # start, and the file it names is the one thing in the record that a DIFFERENT process is still
    # writing to.
    if ($handoffObj) { $handoffObj = Test-HandoffPointer -Pointer $handoffObj -Now $now }

    $pred = Prior 'predecessor' $null
    if ($Declare -and $Predecessor) {
        $parts = $Predecessor -split '[/\\]', 2
        if ($parts.Count -eq 2) { $pred = [ordered]@{ boxKey = $parts[0]; sessionKey = $parts[1] } }
    }

    # Resolved ONCE, before the record is built, so the record and the warning cannot disagree.
    # Whichever label this invocation is actually about: a declaration wins, a derived label fills a
    # vacuum, and on a plain -Record pass there is no new label, so the prior verdict is carried
    # (BACKLOG #5876). `seat` itself is carried on that same condition, so the two stay paired.
    #
    # CARRIED, NOT RE-RESOLVED, because the resolver's objection would print on every hook pass. The
    # cost: a carried verdict is the roster's answer WHEN THE LABEL WAS RESOLVED, and it goes stale
    # if the roster changes afterwards, until a declaration next names a seat with -Seat.
    $labelUnderTest = if ($Declare -and $Seat) { $Seat }
                      elseif ($Prompt -and $DerivedSeat -and -not (Prior 'seat' $null)) { $DerivedSeat }
                      else { $null }
    $seatRoster = Resolve-SeatAgainstRoster -Label $labelUnderTest
    if (-not $labelUnderTest) {
        $seatRoster.Canonical = Prior 'seatCanonical' $seatRoster.Canonical
        $seatRoster.Verdict = Prior 'seatRosterVerdict' $seatRoster.Verdict
    }

    # Capped by the COLLAPSED length (BACKLOG #5764): the raw length overran a collapsed string.
    $collapsedNotes = if ($Notes) { $Notes -replace '\s+', ' ' } else { '' }
    if ($collapsedNotes.Length -gt 2000) {
        # Never split a surrogate pair: a lone high half would not survive the UTF-8 write.
        $cut = if ([char]::IsHighSurrogate($collapsedNotes[1999])) { 1999 } else { 2000 }
        $collapsedNotes = $collapsedNotes.Substring(0, $cut)
    }
    $rec = [ordered]@{
        schema           = $SCHEMA
        writerVersion    = $WRITER
        asOf             = $now
        asOfSource       = if ($Record) { 'hook:Stop' } elseif ($Declare) { 'cli:Declare' } elseif ($Close) { 'cli:Close' } else { 'cli:other' }
        writes           = [int](Prior 'writes' 0) + 1
        lifecycle        = $lifecycle
        lifecycleAt      = $lifecycleAt
        episodeStart     = $episodeStart
        boxKey           = $boxKey
        # The machine that wrote this record. Every liveness reader checks it before probing a path
        # on its own disk; see Test-CoordRecordIsHere and docs/COORD-SHARED-ROOT.md.
        host             = Get-CoordHost
        worktree         = $wt
        worktreeSource   = $script:WorktreeSource
        sessionId        = $sk.Id
        sessionKey       = $sk.Key
        sessionIdSource  = $sk.Source
        kind             = if ($payload -and ($payload.PSObject.Properties.Name -contains 'kind')) { [string]$payload.kind } else { $null }
        entrypoint       = if ($payload -and ($payload.PSObject.Properties.Name -contains 'entrypoint')) { [string]$payload.entrypoint } else { $null }
        pid              = $PID
        configRootLabel  = $cr.Label
        configRootSource = $cr.Source
        poolEpoch        = Get-PoolEpoch -SeatsDir $script:SeatsDir
        # The roster's verdict on the label in `seat`, as of when that label was resolved. ADDITIVE:
        # `seat` below still carries the verbatim label, because every existing reader keys on it.
        seatCanonical     = $seatRoster.Canonical
        seatRosterVerdict = $seatRoster.Verdict
        # A DERIVED label never overwrites a DECLARED one, and never claims to be one. The order
        # here is the whole rule: declared wins, derived fills only a vacuum, prior survives both.
        seat             = if ($labelUnderTest) { $labelUnderTest } else { Prior 'seat' $null }
        seatSource       = if (-not $labelUnderTest) { Prior 'seatSource' $null }
                           elseif ($Declare -and $Seat) { 'declared' }
                           else { 'derived:caller' }
        # Only a declaration is dated as one. A derived seat leaves this null on purpose, so
        # "somebody said what this seat is for" stays answerable from the record alone.
        declaredAt       = if ($Declare -and $Seat) { $now } else { Prior 'declaredAt' $null }
        goal             = if ($Declare -and $Goal) { $Goal } else { Prior 'goal' $null }
        # WHEN THE SEAT WAS LAST ASKED, and only ever set while the goal is still missing. Once a
        # goal exists the question is answered and re-stamping it would turn a silence into noise.
        # This is the field that makes an undeclared seat readable: asked-and-ignored and
        # never-asked are different failures with different fixes.
        goalPromptedAt   = if ($Prompt -and -not (Prior 'goal' $null)) { $now } else { Prior 'goalPromptedAt' $null }
        done             = if ($Declare -and $Done) { $Done } else { Prior 'done' $null }
        outOfScope       = if ($Declare -and $OutOfScope) { $OutOfScope } else { Prior 'outOfScope' $null }
        branch           = $g.branch
        upstream         = $g.upstream
        tip              = $g.tip
        mergeBase        = $g.mergeBase
        touchedPaths     = $g.touched
        unpushed         = $g.unpushed
        dirty            = $g.dirty
        stashSha         = $g.stashSha
        stashCovers      = $g.stashCovers
        claims           = @(Get-ClaimsFor -Dir (Join-Path $script:SharedRoot 'claims') -Wt $wt -EpisodeStart $episodeStart)
        allocations      = @(Get-AllocationsFor -Dir (Join-Path $script:SharedRoot 'alloc') -Wt $wt -EpisodeStart $episodeStart)
        handoff          = $handoffObj
        predecessor      = $pred
        notes            = if ($Declare -and $Notes) { $collapsedNotes } else { Prior 'notes' '' }
    }

    # Carried forward ONLY where it exists, so a record never cleared keeps its old shape. Without
    # this, the next -Record on a cleared record would drop the audit trail -ClearHandoff wrote.
    $priorClears = Prior 'handoffClears' $null
    if ($null -ne $priorClears) { $rec['handoffClears'] = @($priorClears) }

    # The worktree lock (BACKLOG #2524), BEFORE the record write, so a failed write cannot leave the
    # session unlocked. -Close does not unlock: only the SessionEnd hook does (seat-lock.ps1 says why).
    # -Declare only RELABELS a lock this session's SessionStart placed: SessionStart and SessionEnd
    # come from the same settings file, so a lock is only ever created where its unlock is wired.
    # The line is printed AFTER `wrote <path>`, which callers parse as stdout's first line.
    $lockLine = ''
    if ($Declare -or $Prompt) {
        $mode = if ($Declare) { 'relabel' } else { Get-SeatLockMode }
        $lockLine = Invoke-SeatWorktreeLock -Wt $wt -Seat ([string]$rec.seat) -SessionKey $sk.Key -Mode $mode
    }

    Write-RecordAtomic -Path $recPath -Object $rec
    # ------------------------------------------------------------ the role-card marker
    # A DECLARATION ALSO WRITES `.claude/seat.local.txt`, BECAUSE NOTHING ELSE DOES AND THE CARD
    # HOOK READS NOTHING ELSE. This script writes the fleet episode record; `role-card-inject.ps1`
    # resolves a seat from the marker file and from `$env:KORUS_SEAT`, and never from the record.
    # Two stores, no bridge: a session that did exactly what the SessionStart prompt told it to do
    # got a record and no card, and the failure was silent at the next session start.
    #
    # Measured 2026-09-19: 165 of 171 worktrees on this box carried no marker at all, and the only
    # sessions that had one had typed it by hand on the /seat skill's instruction.
    #
    # THE CANONICAL LABEL IS WRITTEN, NOT THE TYPED ONE, so `-Seat mgr` leaves a marker that reads
    # `manager` and resolves in one step next session.
    #
    # NOTHING IS WRITTEN WHEN THE LABEL RESOLVES TO NO LIVE SEAT. A retired or unknown label already
    # gets a loud stderr notice below; leaving a marker the card hook will refuse would move that
    # failure to the next session start and make it quiet again.
    #
    # THE MARKER CANNOT RIDE INTO A COMMIT: `.gitignore` carries `/.claude/*`, and its negations
    # re-include `settings.json` and `skills/e2e-smoke/SKILL.md` alone. Verified with
    # `git check-ignore -v`. Do not add a negation that reaches the marker.
    if ($Declare -and $Seat -and $seatRoster.Canonical) {
        try {
            $markerPath = Join-Path $wt '.claude/seat.local.txt'
            if ($env:KORUS_AGENT -eq 'codex') {
                if (-not $env:KORUS_STATE_REL) { throw 'Codex state path missing; use scripts/codex/invoke.ps1 run.' }
                $markerPath = Join-Path $wt "$env:KORUS_STATE_REL/seat.local.txt"
            }
            $markerDir = Split-Path -Parent $markerPath
            if (-not (Test-Path -LiteralPath $markerDir)) {
                New-Item -ItemType Directory -Path $markerDir -Force | Out-Null
            }
            Set-Content -LiteralPath $markerPath -Value $seatRoster.Canonical `
                -Encoding utf8NoBOM -NoNewline -EA Stop
        }
        catch {
            # Rule 2: nothing here may throw out of this script. A declaration that recorded but
            # could not leave a marker is still a declaration, and saying so beats losing it.
            Write-WriterError -Stage 'marker' -Message $_.Exception.Message
            try {
                [System.Console]::Error.WriteLine(
                    "seat.ps1: recorded the declaration, but could not write .claude/seat.local.txt " +
                    "($($_.Exception.Message)). No role card will be injected here until it exists.")
            }
            catch { }
        }
    }

    # Said AFTER the write, so the declaration is safely recorded before anything is said about it.
    # Not gated on -Record/-Prompt: a retired seat arriving through a hook is the same defect as one
    # typed at the CLI, and the whole point is that no path stays silent about it.
    #
    # STDERR, NOT Write-Warning. Measured 2026-09-10 on pwsh 7 here: `Write-Warning` renders to
    # STDOUT, which would make this narrate into a session's context on the -Record and -Prompt
    # paths -- the exact thing the comment below those paths forbids. stderr is visible to a person
    # at the CLI, stays out of stdout for anything parsing it, and is the idiom overlap.ps1 uses.
    if ($seatRoster.Message) {
        try { [System.Console]::Error.WriteLine($seatRoster.Message) } catch { }
    }

    # -Prompt is a hook path like -Record: it must not narrate into a session's context. What the
    # session should SEE is the prompt itself, and that is the hook's line to write, not this one's.
    if (-not $Record -and -not $Prompt) {
        Write-Host "wrote $recPath"
        if ($lockLine) { Write-Host $lockLine }
    }
} catch {
    Write-WriterError -Stage 'main' -Message $_.Exception.Message
    Write-Error "seat.ps1: $($_.Exception.Message)" -EA Continue
    # Rule 2 protects the HOOK paths, -Record and -Prompt. Every CLI verb is an act whose caller must
    # hear a failure (BACKLOG #7593).
    $exit = [int]($PSCmdlet.ParameterSetName -notin 'Record', 'Prompt')
}

exit $exit
