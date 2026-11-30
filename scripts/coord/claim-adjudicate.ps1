# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Adjudicate stranded work claims PER KEY, against the durable protection on origin/main.
    Reports and emits commands. Writes nothing, ever -- there is no -Apply and there will not be one.

.DESCRIPTION
    `claim-reconcile.ps1` asks: "did the BRANCH this claim names land?" That question is sound, and
    where it answers yes the release is safe. But a branch is not the unit a claim is about.

    MEASURED 2026-08-18 on the live registry: 20 stranded claims sat on SIX branches, and one of
    those branches carried NINE keys. Those nine claims each received the same verdict for the same
    reason -- "74 commit(s) are not on origin/main" -- which is a fact about the branch and says
    nothing whatever about any one of the nine items. reconcile judged 0 of 20 releasable
    that day. That is not a defect in it: a seat branch accumulates commits from every item the seat
    touched, so branch containment can only ever clear a whole seat at once, and a long-lived seat
    branch never clears.

    THE QUESTION THIS FILE ASKS INSTEAD, and it is the project's own, not one invented here.

    Item #1010's banner on origin/main states the doctrine outright:

        "THE CLAIM PROTECTING IT DOES NOT REPLICATE. #1010 is claimed on one machine, so it is
         absent from the unclaimed pool THERE -- and mefor-coord/claims/ is machine-local and
         unversioned. A seat on any other checkout sees an open, unclaimed, buildable item whose
         work already shipped. This banner is the protection that travels; the claim is not."

    So a claim is not valuable in itself. It is valuable only as protection against a duplicate
    build, and it is a WEAK form of that protection, because it is machine-local and unversioned. The
    moment origin/main carries something that protects the item better -- a CLOSED status banner, or
    a do-not-rebuild banner naming the landing -- the claim is guarding a door already locked from
    the other side, on every checkout, for everyone.

    That is the single release criterion here:

        SUPERSEDED = the item exists in the backlog namespace on origin/main
                     AND its banner there already protects it -- in EVERY copy of the item, where
                     its number stands more than once.

    Nothing else is ever proposed for release. Not age, not quiet, not "the note says it is done".

.NOTES
    WHAT IS DELIBERATELY NOT A RELEASE CRITERION, each because it was tried against the live data on
    2026-08-18 and produced a wrong answer.

    * A `BACKLOG #N` CITATION IN A LANDED COMMIT. It reads like proof and is not. Grepping
      origin/main for `BACKLOG #340` hits 41a8c493, whose message reads "...ci.yml (07b6e55a) and in
      BACKLOG #340, making this the third document to..." -- PROSE REFERENCE, not delivery.
      `BACKLOG #328` hits ca8a7488, "Also BACKLOG #328, sections 1-2" -- delivery of TWO SECTIONS of
      an item, which is not the item. backlog-hygiene.yml matches the bare token `BACKLOG #[0-9]+`
      anywhere in a PR title or body ON PURPOSE, because it enforces that a claiming PR updates the
      banner; it is not, and does not pretend to be, a closure oracle. Citations are collected and
      PRINTED here so a human can follow them, and they never move a verdict.

    * A NOTE THAT SAYS THE WORK IS DONE. Claim notes are carried verbatim and shown, never believed.
      A note may NOMINATE a hypothesis; only origin/main may confirm it. #1010's note said "ALREADY
      LANDED ON MAIN ... Verify before believing me" and it was correct -- and what licenses acting
      on it is that the banner on origin/main independently says so, not that the note did.

    * A BANNER READING OPEN. This cuts one way only. #1010's item on origin/main carries NO status
      glyph at all while carrying a landed-and-do-not-rebuild banner, and its own text explains why:
      "a banner protects nobody until it is on main", and the flip was written on an unmerged branch.
      So OPEN means "not superseded HERE", never "not landed". An OPEN item whose branch carries
      unmerged commits is reported as blocking, never as available.

    * A LANDING PHRASE IN AN OPEN BANNER (BACKLOG #5480 item 1). The do-not-rebuild phrases
      supersede only where no line of the banner run carries an OPEN status symbol anywhere and no
      banner line opens with an unknown symbol (below); Get-BannerState states the rule and its
      reason. An item marked open only in words is the #1010 shape to this test, so at least a
      `**PARTIAL**` banner with no status symbol and a landing phrase supersedes, as on origin/main.

    A HOLD THE LEDGER ROW MUST CLEAR (BACKLOG #5480). A banner-shaped line that opens with a symbol
    in Unicode's Other Symbol category (most emoji), outside the status and decoration lists, holds
    the item whatever else the banner says, because a status the vault adds later is likelier open
    than closed. An unknown symbol of another category, at least an arrow or a letter, is not held
    on. Its BLOCKING line names the symbol and says to correct the ledger row: give it a status this
    grammar knows, or, where the vault has adopted the symbol as a status, add it to the lists here
    and in owed_ledger_acts.py. Correcting the row is also the remedy for every other hold that is
    not a plain OPEN: at least a closed symbol beside an open one, an open symbol only in prose, no
    status line this tool counts, and copies or readings that disagree. A plain OPEN reads as one
    open status in every copy and reading. Only it gets the land-or-abandon decision.

    A STALE LEDGER (BACKLOG #5480 items 5 and 10). A ledger checkout that has not fetched errs BOTH
    ways: a banner it has not fetched reads as absent, which holds a claim that is safe to release,
    and an item reopened since its last fetch still reads CLOSED there, which prints a release line
    for open work. This tool does not fetch, so it bounds two readings, either of which may show the
    checkout recent: the pinned commit's own committer date, and the checkout's FETCH_HEAD where it
    names that commit as main of origin's URL, so a fetch into a vault nobody merged to since still
    counts and the remedy is the fetch, not a wider bound. Both older than -LedgerMaxAgeHours (24 by
    default) refuses, and so does a commit dated more than an hour in the future with no such
    fetch, since its age cannot be read. These two readings bound staleness from below and do not
    prove a recent read: at least `git fetch --append` refreshes FETCH_HEAD's time while keeping an
    older `main` line. The age is checked only after the corpus admits an item heading, so a stub
    refuses as a stub first.

    It also refuses a -LedgerRepo that shares a root commit with this repository, since a clone of
    it from before 2026-09-13 still carries a full, stale ledger; and one that carries this
    repository's package, messagefoundry/__init__.py, which is either such a clone (pass a vault
    checkout instead) or a vault checkout last fetched before 2026-09-26, when the vault still
    carried the package (fetch it).

    WHY THERE IS NO -Apply. `claim.ps1` owns the .history ledger: it writes the record BEFORE
    removing the file and refuses the release if the record cannot be written (BACKLOG #1068). A
    second writer of that file would be a second definition of it. This emits `claim.ps1 -Release`
    lines for a human to read and run. The bias is claim-reconcile.ps1's, unchanged and restated: a
    false release hands a key to a second session and invites the duplicate build the registry
    exists to stop, which is strictly worse than a stale line in a file.

    WHAT THIS CANNOT SEE. It reads the backlog namespace on origin/main and nothing else. A key that
    is not a backlog number -- `ha-recheck-inc145` and `usage-forecast` on the live registry -- has
    no item to read and is reported NO-ITEM, which means "this instrument does not reach it", never
    "it is worthless". Read SUPERSEDED as a floor on what is safe to release, and every other verdict
    as a question this could not close.

    WHERE THE LEDGER IS (BACKLOG #5480). The backlog ledger left this repository on 2026-09-13 for
    the maintainer-internal repository (the vault), and docs/BACKLOG.md here is a stub that holds no
    item. -LedgerRepo names a vault checkout. The namespace is then read there, at that checkout's
    origin/main resolved once to a SHA, while the claims, the branch ahead counts and the delivery
    citations stay this repository's. Without -LedgerRepo the namespace is read here, which refuses
    on the stub.

.EXAMPLE
    pwsh -NoProfile -File scripts\coord\claim-adjudicate.ps1 -LedgerRepo <vault checkout>
    pwsh -NoProfile -File scripts\coord\claim-adjudicate.ps1 -LedgerRepo <vault checkout> -Json
    pwsh -NoProfile -File scripts\coord\claim-adjudicate.ps1 -LedgerRepo <vault checkout> -Key 1010
    pwsh -NoProfile -File scripts\coord\claim-adjudicate.ps1 -LedgerRepo <vault checkout> -IncludeHeld
#>
[CmdletBinding()]
param(
    # Machine-readable output for a caller that wants to act on the classification.
    [switch]$Json,
    # Adjudicate one key only. The key as it appears in the registry, not a file name; an unreadable
    # claim, which carries no key, is matched by the file name claim.ps1 gives this key.
    [string]$Key = "",
    # Also adjudicate claims whose holder still exists. Off by default: a live holder is being worked
    # and the claim is doing its job, so the question does not arise.
    [switch]$IncludeHeld,
    # Audit a claims set that is not the live registry -- the same escape hatch, and for the same
    # reason, as claim-reconcile.ps1's: replaying these rules over already-released claims lets a
    # release be cross-checked without a second copy of the rules existing anywhere.
    [string]$ClaimsDir = "",
    # A checkout of the repository that holds the backlog ledger (the vault). Every backlog-namespace
    # read runs there, pinned to its origin/main. See "WHERE THE LEDGER IS" in .NOTES.
    [string]$LedgerRepo = "",
    # How old the ledger's pinned commit may be before the run refuses, in hours. See "A STALE LEDGER"
    # in .NOTES: a checkout that has not fetched can show a since-reopened item CLOSED.
    [ValidateRange(1, 87600)]
    [int]$LedgerMaxAgeHours = 24
)

# A CLAUDE CODE CLOUD SESSION REACHES NO OTHER SESSION THROUGH THIS SCRIPT: its --git-common-dir is
# the VM's own clone, so a read finds nothing there and the empty answer looks clean. CLAUDE.md
# section 5, "A cloud session is a Builder in its own session"; tests/test_coord_cloud_refusal.py
# holds the copies equal.
if ($env:CLAUDE_CODE_REMOTE -eq 'true') {
    [Console]::Error.WriteLine('claim-adjudicate.ps1: refused in a Claude Code cloud session (CLAUDE_CODE_REMOTE=true). This VM''s .git/mefor-coord reaches no other session, so nothing was read or recorded.')
    exit 3
}

$ErrorActionPreference = "Stop"

# Banners carry emoji. On a cp1252 console git's output decodes to mojibake and every glyph test
# silently fails -- a gate unreadable exactly when it fires is BACKLOG #1221, and this file will not
# add a second instance of it.
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch { }

# Anchored on the SCRIPT, not the caller's directory: this must resolve the repo it belongs to even
# when invoked by absolute path from another worktree. Same reasoning as alloc.ps1 and claim.ps1.
$repo = (& git -C $PSScriptRoot rev-parse --path-format=absolute --show-toplevel 2>$null)
if (-not $repo) { throw "scripts/coord/ is not inside a git repository: $PSScriptRoot" }
$repo = $repo.Trim()
# coord-root.ps1 is required; without it this refuses rather than guess (docs/COORD-SHARED-ROOT.md).
$coordRootScript = Join-Path $PSScriptRoot 'coord-root.ps1'
if (-not (Test-Path -LiteralPath $coordRootScript -PathType Leaf)) {
    [Console]::Error.WriteLine("claim-adjudicate.ps1: REFUSED -- $coordRootScript is missing, so the coordination root cannot be resolved and nothing was scanned.")
    exit 2
}
. $coordRootScript

if ($ClaimsDir) { $claimsDir = $ClaimsDir }
else {
    # A read-only report, but a report over a fallback registry would read as the fleet's. Say why and stop.
    $resolved = Resolve-CoordDir -From $repo -Kind 'claims'
    if ($resolved.Error) {
        [Console]::Error.WriteLine("claim-adjudicate.ps1: the claim registry could not be resolved, so nothing was scanned: $($resolved.Error)")
        exit 2
    }
    $claimsDir = $resolved.Path
}
$claimTool = Join-Path $PSScriptRoot "claim.ps1"

function ConvertTo-Norm([string]$Path) {
    if (-not $Path) { return "" }
    ($Path -replace '\\', '/').TrimEnd('/').ToLowerInvariant()
}

if (-not (Test-Path -LiteralPath $claimsDir)) {
    # NEVER LOOKED is not CLEAN. A tidy report over a directory that was never read is the silence
    # these tools exist to remove.
    if ($Json) { [pscustomobject]@{ scanned = $false; claims = @() } | ConvertTo-Json -Depth 6 }
    else { Write-Host "No claims directory at $claimsDir -- nothing was scanned." -ForegroundColor Yellow }
    exit 0
}

# ONE WRAPPER FOR THE NAMESPACE READS, so the exit check and the stderr carry cannot be dropped from
# one of them. Both preferences are pinned in the function's own scope: under the script's "Stop",
# with $PSNativeCommandUseErrorActionPreference true, git's first stderr line or its exit code throws
# a generic error and the refusal below, with git's own words, never prints. alloc.ps1's
# Invoke-SweepGit is the same shape for the same reason. $In is the repository the read runs in:
# this one, or the ledger checkout -LedgerRepo names. $Consequence replaces the namespace sentence
# for a read that is not of the namespace (BACKLOG #5480 item 11): under -LedgerRepo this
# repository's main is not the namespace, so a failure there must not say it is.
function Invoke-NamespaceGit([string]$In, [string[]]$GitArgs, [string]$What, [string]$Why, [string]$Consequence = "") {
    $ErrorActionPreference = "Continue"
    $PSNativeCommandUseErrorActionPreference = $false
    $global:LASTEXITCODE = -1
    $all = @(& git -C $In @GitArgs 2>&1)
    $code = $LASTEXITCODE
    $detail = (@($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n  ").Trim()
    if ($code -ne 0) {
        if (-not $Consequence) { $Consequence = "cannot adjudicate any key against a namespace that was $Why" }
        throw "could not read $What (git $($GitArgs[0]) exited $code): $Consequence. git said:`n  $detail"
    }
    # A clean exit can still carry a warning (a broken or ambiguous ref, say). Echoed to stderr, so
    # it neither disappears nor lands in the -Json document on stdout; not refused, git answered.
    if ($detail) {
        [Console]::Error.WriteLine("claim-adjudicate.ps1: WARNING -- git $($GitArgs[0]) exited 0 but wrote to stderr while reading $What. git said:`n  $detail")
    }
    @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
}

# origin/main is the reference, never local main: measured 2026-08-16, local main was 24 commits
# behind on this clone. Here the staleness bites in a specific way -- a banner that has landed but
# not been fetched reads as ABSENT, which holds a claim that is safe to release.
#
# RESOLVED TO ONE SHA, ONCE, per repository. Every later read takes the SHA, never the name, so a
# fetch landing mid-run cannot hand one read an older tree and the next a newer one. The name stays
# for the prose. The refs are spelled in full, because git resolves a bare `origin/main` to a tag or a
# local branch of that name before the remote-tracking ref, and the ambiguity warning is on stderr.
#
# $AllowLocal is this repository's long-standing fallback to local main where origin/main is absent.
# The ledger checkout gets NO fallback (BACKLOG #5480): there a local-only commit could carry a CLOSED
# banner nobody published, and reading it would RELEASE a claim on protection that does not travel --
# the costly direction, not the harmless one. So a ledger checkout without origin/main refuses, with
# git's own words, through the wrapper.
function Resolve-PinnedMain([string]$In, [switch]$AllowLocal, [string]$Consequence = "") {
    $ref = "origin/main"
    if ($AllowLocal) {
        $sha = "$(& git -C $In rev-parse --verify --quiet refs/remotes/origin/main 2>$null)".Trim()
        if ($sha) { return [pscustomobject]@{ Ref = $ref; Sha = $sha; IsRemote = $true } }
        $ref = "main"
    }
    $full = if ($ref -eq "main") { "refs/heads/main" } else { "refs/remotes/origin/main" }
    $sha = (@(Invoke-NamespaceGit $In @('rev-parse', '--verify', "$full^{commit}") "$ref in $In" "not read" $Consequence) -join '').Trim()
    [pscustomobject]@{ Ref = $ref; Sha = $sha; IsRemote = ($ref -eq "origin/main") }
}

# This repository's reference: the citation log and the ahead counts, and the namespace when no
# -LedgerRepo is given. Under -LedgerRepo it is not the namespace, and its refusal says what it is.
$engineConsequence = if ($LedgerRepo) {
    "cannot count the claimed branches' commits or collect their citations against this repository's main, so no key was adjudicated"
} else { "" }
$pinned = Resolve-PinnedMain $repo -AllowLocal -Consequence $engineConsequence
$mainRef = $pinned.Ref; $mainSha = $pinned.Sha; $mainIsRemote = $pinned.IsRemote

# ---------------------------------------------------------------------------------------------
# WHICH REPOSITORY HOLDS THE LEDGER (BACKLOG #5480).
#
# With -LedgerRepo every namespace read -- the rev-parse, the ls-tree and each git show -- runs in
# that checkout, against ITS origin/main resolved once to a SHA. The claims, the ahead counts and the
# citations stay this repository's: the branches and the landed commits live here, not in the
# ledger's history. Without -LedgerRepo the namespace is read here, which refuses below on the stub.
# ---------------------------------------------------------------------------------------------
if ($LedgerRepo) {
    $ledgerPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LedgerRepo)
    $ledgerRoot = (@(Invoke-NamespaceGit $ledgerPath @('rev-parse', '--path-format=absolute', '--show-toplevel') "-LedgerRepo $ledgerPath as a git repository" "not read") -join '').Trim()
    $ledgerPinned = Resolve-PinnedMain $ledgerRoot
    $ledgerAt = "ledger:$($ledgerPinned.Ref)@$($ledgerPinned.Sha.Substring(0, [Math]::Min(12, $ledgerPinned.Sha.Length)))"
    $remedy = " Check that -LedgerRepo names a checkout of the ledger repository (the vault)."
}
else {
    $ledgerRoot = $repo; $ledgerPinned = $pinned; $ledgerAt = $mainRef
    $remedy = (" The ledger lives in the maintainer-internal repository (the vault) since " +
        "2026-09-13, and docs/BACKLOG.md here is a stub: pass -LedgerRepo <vault checkout> to read it there.")
}
$ledgerRef = $ledgerPinned.Ref; $ledgerSha = $ledgerPinned.Sha

# ---------------------------------------------------------------------------------------------
# IS IT THE LEDGER (BACKLOG #5480 item 10).
#
# NOT THIS REPOSITORY. A clone of this repository that last fetched before 2026-09-13 still carries
# the full ledger on its origin/main, with real item headings, only stale. The age bound further on
# refuses it at its default; this check is what refuses it once that bound has been widened. Two
# signs, because neither alone holds: a shared root commit, which a SHALLOW clone hides (its roots
# are its shallow boundary, and vault checkouts are shallow in use), and this repository's own
# package at the pinned commit, which every engine commit carries. The root sign names this
# repository. The package sign does not: the vault carried the package too until 2026-09-26, so a
# vault checkout last fetched before then carries it as well, and that refusal names both causes
# and a remedy for each. Passing both proves the checkout is neither; it does not prove which
# repository it is, and the item-heading admission below is what refuses one that holds no ledger.
# The age bound runs after that admission; see IS IT RECENT below.
# ---------------------------------------------------------------------------------------------
if ($LedgerRepo) {
    $engineRoots = @(Invoke-NamespaceGit $repo @('rev-list', '--max-parents=0', $mainSha) "the root commits of $mainRef in $repo" "not read" $engineConsequence)
    $ledgerRoots = @(Invoke-NamespaceGit $ledgerRoot @('rev-list', '--max-parents=0', $ledgerSha) "the root commits of $ledgerRef ($ledgerSha) in $ledgerRoot" "not read")
    $shared = @($ledgerRoots | Where-Object { $_ -and ($engineRoots -ccontains $_) })
    $package = @(Invoke-NamespaceGit $ledgerRoot @('ls-tree', '--name-only', $ledgerSha, '--', 'messagefoundry/__init__.py') "the tree of $ledgerRef ($ledgerSha) in $ledgerRoot" "not read")
    if ($shared.Count) {
        throw ("-LedgerRepo $ledgerRoot shares root commit $($shared[0]) with this repository, so it is " +
            "a checkout of this repository and not of the ledger's. Its backlog files are this " +
            "repository's stub, or a ledger copy from before 2026-09-13 that nothing keeps current. " +
            "Refusing rather than adjudicate against it.$remedy")
    }
    if (@($package | Where-Object { $_ }).Count) {
        # TWO CAUSES, AND EACH HAS ITS OWN REMEDY (BACKLOG #5480, Lander hold on 64695101cd3). The vault
        # carried this package too until 2026-09-26, so the sign alone cannot tell the two apart.
        throw ("-LedgerRepo $ledgerRoot carries this repository's package, messagefoundry/__init__.py, " +
            "at $ledgerRef ($ledgerSha). Either it is a checkout of this repository (an engine " +
            "checkout), whose backlog files are its stub or a ledger copy from before 2026-09-13 that " +
            "nothing keeps current: pass a checkout of the ledger repository (the vault) as -LedgerRepo " +
            "instead. Or it is a vault checkout last fetched before 2026-09-26, when the vault still " +
            "carried that package: run 'git -C `"$ledgerRoot`" fetch origin' and adjudicate again. " +
            "Refusing rather than adjudicate against it.")
    }
}

# ---------------------------------------------------------------------------------------------
# THE BACKLOG NAMESPACE ON $ledgerRef OF $ledgerRoot.
#
# It spans MORE THAN ONE FILE and always has: docs/BACKLOG.md carries open items, retired ones are
# moved verbatim into docs/archive/backlog/. backlog_status_check.py parses every default source into
# ONE namespace precisely so a number re-used across the two is detectable. Reading only BACKLOG.md
# here would make every CLOSED item look like it had no item at all -- turning the safest releases
# in the population into unreachable ones, silently.
#
# THOSE TWO PLACES AND NO OTHER. The ledger repository also carries plan and handoff files with
# BACKLOG in their names and `## N.` headings of their own (measured 2026-11-19 on the vault's
# origin/main: two such files, under docs/releases/ and docs/security/handoff/). Matching the word
# anywhere under docs/ let those headings join the namespace as items, so a key the ledger lacks
# would take a plan step's text as its banner. Under docs/archive/backlog/ a file is read when its
# name matches BACKLOG*.md, the vault checker's own location glob; a README or notes file there is
# not a ledger, and since the archive sorts first, its headings would shadow live items.
# ---------------------------------------------------------------------------------------------
#
# `-z` because without it git QUOTES a path holding a non-ASCII byte or a control character, and a
# quoted name is not a path git show can read. pwsh splits native output on newlines, so rejoin on
# newline before splitting on NUL. A FAILED ls-tree REFUSES, for the reason a failed git show does.
$treeNames = (@(Invoke-NamespaceGit $ledgerRoot @('ls-tree', '-r', '-z', '--name-only', $ledgerSha, '--', 'docs/BACKLOG.md', 'docs/archive/backlog/') "the tree of $ledgerRef ($ledgerSha) in $ledgerRoot" "not read") -join "`n") -split "`0"
$backlogFiles = @($treeNames | Where-Object { ($_ -split '/')[-1] -clike 'BACKLOG*.md' })
if (-not $backlogFiles.Count) {
    throw "no backlog file found on $ledgerRef ($ledgerSha) in ${ledgerRoot}: cannot adjudicate any key against a namespace that was not read.$remedy"
}

# A FILE NAMED BACKLOG IS NOT A LEDGER (BACKLOG #5480). The ledger left this repository on
# 2026-09-13 and docs/BACKLOG.md is now a stub that holds no item. Counting files therefore passed on
# a namespace that holds nothing, and every numeric key then read NO-ITEM -- the same never-looked
# report the check above refuses. So a file joins the corpus only if it holds an item heading, in
# the shape Get-ItemBlock matches, and a corpus left empty refuses. A stub is then never listed as a
# source either. A file that could not be READ refuses too: dropping it silently would turn its
# items into NO-ITEM the same way. The test is the index below: a file joins when it gave an item.
#
# TWO READINGS, AND A RELEASE NEEDS BOTH (BACKLOG #5480, Manager repair after review round three).
#
# RAW is origin/main's reading: git's output as PowerShell splits it into lines -- at `\n`, `\r\n`
# and a lone `\r` (measured 2026-11-29), rejoined on `\n` -- PowerShell's blank test, and a key that
# matches a heading's digits exactly as written. NORMALISED is owed_ledger_acts.py's: Python's
# splitlines() breaks (U+2028, U+2029, U+0085, \v, \f, \x1c-\x1e, as well as \r and \n) turned into
# `\n` once at load, Python's blank test, and headings keyed by numeric value.
#
# Each reading is right where the other is not, and each alone released open work somewhere the
# other held it: the raw one past a U+2028 that hides an OPEN line, the normalised one where a
# control-character line ends the banner run early or a U+2028 makes a CLOSED line. So the raw
# reading alone decides whether the key names an item at all, no key origin/main read NO-ITEM is
# released ($namingFiles, below), and the normalised reading may only ADD copies and lines that
# hold. An item supersedes only when every copy in BOTH readings protects it.
$LINE_BREAK = [regex]'\r\n|[\n\r\v\f\x1c\x1d\x1e\x85  ]'
# KEYED ORDINALLY, as git names a path (BACKLOG #5480, Lander hold on 64695101cd3). PowerShell's own
# tables fold case, so of two files whose names differ only in case the second overwrote the first
# here, and an archive copy reading OPEN vanished behind a same-named file holding no item: a release
# origin/main, which admitted only files holding an item heading, did not print.
function New-OrdinalMap { [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal) }
$loaded = @{ raw = (New-OrdinalMap); norm = (New-OrdinalMap) }
foreach ($bf in $backlogFiles) {
    $text = (Invoke-NamespaceGit $ledgerRoot @('show', "${ledgerSha}:$bf") "${ledgerRef}:$bf in $ledgerRoot" "only partly read") -join "`n"
    $loaded.raw[$bf] = $text
    $loaded.norm[$bf] = $LINE_BREAK.Replace($text, "`n")
}

# EVERY ITEM HEADING, INDEXED ONCE (BACKLOG #5480 item 8). A per-key regex over the whole corpus,
# followed by a copy of everything after the match, cost about 1.5 s a key on the 35 MB vault ledger.
# One pass over each file records where every `## N.` heading starts and where the next `## `
# heading ends it; a key then reads its blocks out of that map. The grammar is the one the per-key
# match used: the heading's digits as written, and the block running to the next level-2 heading.
#
# EVERY COPY, NOT THE FIRST (item 2). A number standing in both ledger files -- mid-move between
# them -- or twice in one file has as many blocks here as it has headings, and the verdict below
# supersedes only when every copy protects the item. Taking the first copy took the archive's, since
# it sorts first, and a CLOSED archive copy then released a claim the live copy still holds OPEN.
# owed_ledger_acts.py reads such a row OPEN if either copy is, and this is the same rule.
#
# ONE SCAN PER FILE: every level-2 heading, with the item number captured where the heading is an
# item's. `^##\s` then `\s*\d+\.\s` is the per-key pattern `^##\s+N\.\s` split in two. A
# `Regex.Match(text, startat)` per heading was tried first and rescanned the text from each start.
#
# KEYED BY THE NUMBER IN THE NORMALISED READING, BY ITS SPELLING IN THE RAW ONE. owed_ledger_acts.py
# keys a row by int(), so `## 079.` and `## 79.` are copies of one row there; the normalised index
# reads each digit as its value, as int() does for a decimal digit in the Basic Multilingual Plane,
# and drops leading zeros. The raw index keeps the digits as written, origin/main's key, so a
# spelling origin/main never matched cannot make a key resolve. .NET's `\d` matches one UTF-16 unit,
# so at least a heading spelled in decimal digits outside that plane, or one with \x1f after its
# dot, is indexed in neither reading while owed_ledger_acts.py reads it: that copy is never judged,
# and the key can supersede on its other copies, as on origin/main, which does not read it either.
function ConvertTo-ItemNumber([string]$Digits) {
    $t = (-join @(foreach ($c in $Digits.ToCharArray()) { [int][char]::GetNumericValue($c) })).TrimStart('0')
    if ($t) { $t } else { '0' }
}
$heading = [regex]'(?m)^##\s(?:\s*(?<n>\d+)\.\s)?'
$itemIndex = @{}
$corpus = @{ raw = (New-OrdinalMap); norm = (New-OrdinalMap) }
foreach ($mode in 'raw', 'norm') {
    $itemIndex[$mode] = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([StringComparer]::Ordinal)
    foreach ($f in $loaded[$mode].Keys) {
        $text = $loaded[$mode][$f]
        $starts = [System.Collections.Generic.List[int]]::new()
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($h in $heading.Matches($text)) {
            $starts.Add($h.Index)
            if ($h.Groups['n'].Success) { $items.Add($h) }
        }
        if (-not $items.Count) { continue }
        $corpus[$mode][$f] = $text
        foreach ($m in $items) {
            # The block runs to the first heading starting at or after this heading's own end.
            $headEnd = $m.Index + $m.Length
            $j = $starts.BinarySearch($headEnd)
            if ($j -lt 0) { $j = -bnot $j }
            $end = if ($j -lt $starts.Count) { $starts[$j] } else { $text.Length }
            # RAW ENDS AT AN INLINE `##` RIGHT AFTER THE HEADING, as origin/main's per-key match did: it
            # searched `(?m)^##\s` in the text after the heading, where position 0 counts as a line
            # start, so `## 5. ## x` was a block of the heading alone and read NO-BANNER. Running on to
            # the banner below released what origin/main held (review of 84e2fb72656).
            if ($mode -eq 'raw' -and [regex]::IsMatch($text.Substring($headEnd, [Math]::Min(3, $text.Length - $headEnd)), '^##\s')) {
                $end = $headEnd
            }
            $n = if ($mode -eq 'raw') { $m.Groups['n'].Value } else { ConvertTo-ItemNumber $m.Groups['n'].Value }
            if (-not $itemIndex[$mode].ContainsKey($n)) { $itemIndex[$mode][$n] = [System.Collections.Generic.List[object]]::new() }
            $itemIndex[$mode][$n].Add([pscustomobject]@{ File = $f; Start = $m.Index; Length = $end - $m.Index })
        }
    }
}
# A file joins the corpus, as origin/main admitted it, when its RAW text holds an item heading.
if (-not $corpus.raw.Count) {
    throw ("no backlog item heading found in the backlog file(s) on $ledgerRef ($ledgerSha) in " +
        "$ledgerRoot ($($backlogFiles -join ', ')), so there is no ledger there to adjudicate any " +
        "key against. Refusing rather than report every key NO-ITEM.$remedy")
}
$corpusFiles = @($corpus.raw.Keys | Sort-Object)
# THE FILES THAT MAY RELEASE A KEY. Of two files whose names differ only in case, origin/main's
# case-folding table kept the last one holding an item heading, so a key that only the other file
# holds read NO-ITEM there. That file's copies are judged here, so they can hold an item, but they
# never release one on their own. $folded is that same table, on purpose.
$folded = @{}
foreach ($f in $corpus.raw.Keys) { $folded[$f] = $f }
$namingFiles = [System.Collections.Generic.HashSet[string]]::new([string[]]@($folded.Values), [StringComparer]::Ordinal)

# IS IT RECENT (BACKLOG #5480 item 10). The rule and its reason are .NOTES' "A STALE LEDGER"; the
# code below is its only copy. It runs only after the refusals above, so a namespace with no item
# heading -- this repository's stub, with no -LedgerRepo -- gets the answer that points to the vault
# first, not a fetch that would only lead back to it (Lander hold on 64695101cd3).
# --no-show-signature: a `log.showSignature` setting otherwise prints gpg lines before the date.
$ledgerStamp = (@(Invoke-NamespaceGit $ledgerRoot @('log', '-1', '--no-show-signature', '--format=%ct', $ledgerSha) "the commit date of $ledgerRef ($ledgerSha) in $ledgerRoot" "not read") -join '').Trim()
if ($ledgerStamp -notmatch '^\d+$') {
    throw "could not read the commit date of $ledgerRef ($ledgerSha) in ${ledgerRoot}: git printed '$ledgerStamp'. Refusing rather than adjudicate against a ledger of unknown age."
}
$nowSec = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$commitAgeHours = ($nowSec - [long]$ledgerStamp) / 3600.0
# FETCH_HEAD is per worktree, so this reads the fetch made in THIS checkout. A line counts only where
# it names the pinned commit as `main` of ORIGIN's URL, spelled as git writes it there: a fetch of
# another branch, or of another remote whose main happens to sit at the same commit, says nothing of
# when origin was last read. The file's time is the age, so this is a floor on staleness, not proof
# of a recent read: at least `git fetch --append` keeps an earlier `main` line and refreshes the
# file's time, so a `main` line from an old fetch can read as recent.
#
# GIT'S OWN SPELLING (BACKLOG #5480, Lander hold on 64695101cd3). builtin/fetch.c writes the URL
# through transport_anonymize_url(), then drops trailing slashes and a `.git` suffix. Anonymising
# drops everything up to the first `@`: in a URL with a `://` scheme where no `/` comes before that
# `@`, and in one with no `://` (scp-style `user@host:path`) where a `:` follows the `@` and the URL
# is not a local path. The suffix strip is case-sensitive, so a `.GIT` suffix stays. A spelling that
# differs from git's only refuses (the remedy then fails), never releases.
function ConvertTo-FetchHeadUrl([string]$Url) {
    $at = $Url.IndexOf([char]'@')
    $colon = $Url.IndexOf([char]':'); $slash = $Url.IndexOf([char]'/')
    $local = ($colon -lt 0) -or ($slash -ge 0 -and $slash -lt $colon) -or ($IsWindows -and $Url -cmatch '^[A-Za-z]:')
    if ($at -ge 0 -and -not $local) {
        $scheme = $Url.IndexOf('://', [StringComparison]::Ordinal)
        if ($scheme -lt 0) {
            if ($Url.IndexOf([char]':', $at + 1) -ge 0) { $Url = $Url.Substring($at + 1) }
        }
        elseif ($Url.Substring(0, $scheme) -cmatch '^[A-Za-z0-9+.-]*$') {
            $after = $Url.IndexOf([char]'/', $scheme + 3)
            if ($after -lt 0 -or $after -gt $at) { $Url = $Url.Substring(0, $scheme + 3) + $Url.Substring($at + 1) }
        }
    }
    $Url = $Url.TrimEnd('/')
    if ($Url.Length -gt 5 -and $Url.EndsWith('.git', [StringComparison]::Ordinal)) { $Url = $Url.Substring(0, $Url.Length - 4) }
    $Url
}
$fetchAgeHours = $null
$fetchHead = (@(Invoke-NamespaceGit $ledgerRoot @('rev-parse', '--path-format=absolute', '--git-path', 'FETCH_HEAD') "the FETCH_HEAD path of $ledgerRoot" "not read") -join '').Trim()
$originUrl = "$(& git -C $ledgerRoot remote get-url origin 2>$null)".Trim()
if ($originUrl) { $originUrl = ConvertTo-FetchHeadUrl $originUrl }
if ($originUrl -and $fetchHead -and (Test-Path -LiteralPath $fetchHead -PathType Leaf)) {
    $want = [regex]::Escape($ledgerSha) + "\t[^\t]*\tbranch 'main' of " + [regex]::Escape($originUrl) + '$'
    $named = @(Get-Content -LiteralPath $fetchHead -Encoding utf8 | Where-Object { $_ -cmatch "^$want" })
    if ($named.Count) {
        $fetchAgeHours = ($nowSec - [DateTimeOffset]::new((Get-Item -LiteralPath $fetchHead).LastWriteTimeUtc).ToUnixTimeSeconds()) / 3600.0
    }
}
$recent = { param($age) ($null -ne $age) -and ($age -ge -1) -and ($age -le $LedgerMaxAgeHours) }
if (-not ((& $recent $commitAgeHours) -or (& $recent $fetchAgeHours))) {
    $when = [DateTimeOffset]::FromUnixTimeSeconds([long]$ledgerStamp).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $age = if ($commitAgeHours -lt -1) { "dated $([Math]::Floor(-$commitAgeHours)) hours in the FUTURE, so its age cannot be read" }
           else { "$([Math]::Floor($commitAgeHours)) hours ago, past -LedgerMaxAgeHours $LedgerMaxAgeHours" }
    $fetched = if ($null -eq $fetchAgeHours) { "and this checkout's FETCH_HEAD does not name it as main" }
               else { "and this checkout last fetched it $([Math]::Floor($fetchAgeHours)) hours ago" }
    throw ("the ledger at $ledgerRef ($ledgerSha) in $ledgerRoot was committed $when, $age, $fetched. " +
        "A stale ledger can show a since-reopened item CLOSED and print a release line for open work. " +
        "Run 'git -C `"$ledgerRoot`" fetch origin' and adjudicate again: a fetch in that checkout counts " +
        "even where nobody has merged since, so a larger -LedgerMaxAgeHours should not be needed.$remedy")
}

# The status vocabulary is backlog_status_check.py's, not this file's, restated as
# owed_ledger_acts.py restates it; tests/test_coord_claim_adjudicate.py holds the codepoints equal to
# that file's. Held as codepoints so the source stays readable on a console that cannot render them,
# and looked up ORDINALLY: PowerShell's own string comparison is a culture collation, under which two
# different symbols can compare equal.
$GLYPH_NAME = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$CLOSED_GLYPH = [System.Collections.Generic.List[string]]::new()
$OPEN_GLYPH = [System.Collections.Generic.List[string]]::new()
# Ordered tables rather than nested arrays, which PowerShell flattens when only one pair is left.
foreach ($e in ([ordered]@{ 0x2705 = 'shipped'; 0x26D4 = 'declined'; 0x1FAA6 = 'retired' }).GetEnumerator()) {
    $g = [char]::ConvertFromUtf32($e.Key); $CLOSED_GLYPH.Add($g); $GLYPH_NAME[$g] = $e.Value
}
foreach ($e in ([ordered]@{ 0x1F522 = 'prioritized'; 0x1F6A7 = 'in progress' }).GetEnumerator()) {
    $g = [char]::ConvertFromUtf32($e.Key); $OPEN_GLYPH.Add($g); $GLYPH_NAME[$g] = $e.Value
}
# The symbols that open blockquote lines in the vault ledger as DECORATION, not status:
# owed_ledger_acts.py's `_DECORATION`, measured there over both ledger files.
$DECORATION = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($cp in @(0x26A0, 0x1F6E0, 0x1F4CC, 0x1F4D0, 0x2B06, 0x1F50E, 0x1F7E2, 0x1F536, 0x1F9ED, 0x1F512, 0x1F501, 0x2B50)) {
    [void]$DECORATION.Add([char]::ConvertFromUtf32($cp))
}

# A STATUS IS A LINE THAT OPENS WITH ONE: `> `, the glyph, an optional variation selector, a space --
# owed_ledger_acts.py's `_BANNER`, restating the vault ledger's grammar. A glyph anywhere else in the
# banner run is decoration or prose, and the vault ledger uses the declined glyph that way inside
# items that are open (measured 2026-11-19: "not started. <declined glyph> OPEN ON EVERY GATE
# MEASURED"). Matching it anywhere read those items CLOSED and printed a release line for open work.
#
# ONE LINE AT A TIME (item 4). `\s` matches a newline too, so a CLOSED glyph alone on its line read
# as a status off the line below it; owed_ledger_acts.py matches one line at a time and does not.
# This reads one line at a time, in each reading. Between `>` and the glyph, .NET's `\s` counts,
# which is narrower than Python's `\s` in that file's `^>\s`: at least \x1f is whitespace to Python
# and not here. So at least a line opening `>`, \x1f and a status glyph is no status line here where
# it is one there: an OPEN glyph on it still blocks a landing phrase as prose, but beside a CLOSED
# status line the item supersedes, as on origin/main, which reads `^>\s` with .NET's `\s` too.
# After a CLOSED glyph only a space or a tab does, stricter than that file in the holding
# direction. An OPEN glyph opening a line holds the item whatever follows it, indented or not, since
# an open status misread costs a stale claim and a closed one misread costs a duplicate build.
$BANNER_SHAPE = [regex]'^(?<ind>\s*)>\s(?<g>[\uD800-\uDBFF][\uDC00-\uDFFF]|[^\x00-\x7F])\uFE0F?(?<sp>[ \t])?'

# Blank, per reading. NORMALISED: as Python's strip() reads it, .NET whitespace plus \x1f, which
# Python counts and .NET does not (\x1c-\x1e are line breaks by then). RAW: origin/main's own test,
# a culture-aware compare that also reads a line of control or zero-width characters as blank.
function Test-BlankLine([string]$Line, [string]$Mode) {
    if ($Mode -eq 'raw') { return ($Line.Trim() -eq '') }
    -not ($Line -creplace '[\s\x1f]', '')
}

# A do-not-rebuild banner is prose, so it is matched on the few phrasings that assert the LANDING
# ITSELF. A bare "do not build" is deliberately absent: a note reading "DO NOT BUILD half B" is
# scope, not a landing, and #340's claim says exactly that about work nobody has done. CASE MATTERS:
# the landing banners are written in capitals, while the vault ledger carries "do not rebuild the
# endpoint" and "do not rebuild them" as SCOPE inside open items (measured 2026-11-19).
$LANDED_BANNER = @(
    'DO NOT REBUILD'
    'THE BUILD HAS LANDED'
    'ALREADY LANDED ON'
    'HAS LANDED ON `?origin/main'
)

function Get-ItemBlock([string]$ItemKey, [string]$Mode) {
    # Every block the key names in one reading, each with its file and reading; empty when it names
    # none. Only a whole-number key can name a backlog item; anything else belongs to a different
    # namespace and must not be pattern-matched into this one.
    if ($ItemKey -notmatch '^\d+$') { return @() }
    $lookup = if ($Mode -eq 'raw') { $ItemKey } else { ConvertTo-ItemNumber $ItemKey }
    $hits = $null
    if (-not $itemIndex[$Mode].TryGetValue($lookup, [ref]$hits)) { return @() }
    @(foreach ($h in $hits) {
            [pscustomobject]@{ File = $h.File; Mode = $Mode; Text = $corpus[$Mode][$h.File].Substring($h.Start, $h.Length) }
        })
}

function Get-LeadingQuote([string]$Block, [string]$Mode) {
    # The banner run: the contiguous blockquote lines that OPEN the item, blank lines allowed between
    # quoted paragraphs. Bounded at the first ordinary prose line, because a blockquote deeper in the
    # body is a citation or an aside and is not the item's status.
    #
    # THE WINDOW IS THE WHOLE RUN, NOT A FIXED NUMBER OF LINES. A 14-line window was tried first on
    # 2026-08-18 and reported #1010 as having no banner: its landed-and-do-not-rebuild banner runs
    # past thirty. A banner missed reads as "not superseded", which holds a claim that is safe to
    # release -- the harmless direction, but it silently empties this tool of its purpose.
    $lines = $Block -split "`r?`n"
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 1; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if ($l -match '^\s*>') { $out.Add($l); continue }
        if (Test-BlankLine $l $Mode) { continue }
        break
    }
    return ($out -join "`n")
}

function Get-BannerState([string]$Block, [string]$Mode) {
    # One block's banner state, whether it protects the item, and the observation it rests on.
    #
    # AN OPEN STATUS LINE WINS OVER A LANDING PHRASE (BACKLOG #5480 item 1). A landing phrase is prose,
    # and an open item's banner carries it as SCOPE: vault #1393 once quoted "DO NOT REBUILD" while it
    # stood open, and a PARTIAL banner names the half that shipped in exactly those words. So the
    # phrase protects an item only where no status line reads OPEN. #1010's shape, a landing banner
    # with no status glyph at all, still supersedes.
    #
    # A SYMBOL THIS COPY OF THE GRAMMAR DOES NOT KNOW HOLDS THE ITEM (item 3). owed_ledger_acts.py
    # reads a banner-shaped line opening with an unknown symbol as a status it cannot judge, and
    # never reads that row CLOSED; a status the vault adds later is far likelier an open one than not.
    # Here it blocks the landing phrase as well, for item 1's reason. The symbol is one in Unicode's
    # Other Symbol category on a banner-shaped line, outside the status and decoration lists. Its
    # BLOCKING line names it and says to correct the ledger row: give the row a status this grammar
    # knows, or, where the vault has adopted a new status symbol, add it to the lists here and in
    # owed_ledger_acts.py, which tests/test_coord_claim_adjudicate.py holds equal.
    #
    # WHERE owed_ledger_acts.py STOPS, A CLOSED LINE STOPS COUNTING. Its banner block is the blank
    # lines and the lines starting `>` under the heading, and the first other line ends it -- an
    # indented `  >` line included, which Get-LeadingQuote keeps. A CLOSED status past that point is
    # one the vault's own reading never sees, so it is not counted. OPEN and unknown lines count
    # wherever they stand, indented or past that point: holding is the cheap direction.
    #
    # AN OPEN GLYPH ANYWHERE IN THE RUN BLOCKS THE LANDING PHRASE. The phrase is plain text, not the
    # status grammar, so it gets no grammar's benefit of the doubt: `> **PARTIAL** <in-progress glyph>
    # half B open. Half A HAS LANDED ON origin/main; DO NOT REBUILD it.` opens with no status line and
    # is still open work.
    $lead = Get-LeadingQuote $Block $Mode
    $closed = [System.Collections.Generic.List[string]]::new()
    $open = [System.Collections.Generic.List[string]]::new()
    $unknown = [System.Collections.Generic.List[string]]::new()
    $closedSeen = $false
    $pastVault = $false
    foreach ($l in ($lead -split "`n")) {
        if (-not (Test-BlankLine $l $Mode) -and -not $l.StartsWith('>', [StringComparison]::Ordinal)) { $pastVault = $true }
        $m = $BANNER_SHAPE.Match($l)
        if (-not $m.Success) { continue }
        $g = $m.Groups['g'].Value
        if ($OPEN_GLYPH.Contains($g)) { $open.Add($g); continue }
        if ($CLOSED_GLYPH.Contains($g)) {
            $closedSeen = $true
            if ($m.Groups['sp'].Success -and -not $m.Groups['ind'].Length -and -not $pastVault) { $closed.Add($g) }
            continue
        }
        if ($DECORATION.Contains($g)) { continue }
        $rune = [System.Text.Rune]::GetRuneAt($g, 0)
        if ([System.Text.Rune]::GetUnicodeCategory($rune) -eq [System.Globalization.UnicodeCategory]::OtherSymbol) {
            $unknown.Add(('U+{0:X4}' -f $rune.Value))
        }
    }
    $openAnywhere = @($OPEN_GLYPH | Where-Object { $lead.Contains($_, [StringComparison]::Ordinal) })
    if (-not $open.Count -and -not $unknown.Count) {
        # CLOSED only where a closed status line stands and no open one does -- the vault's own verdict.
        foreach ($g in $CLOSED_GLYPH) {
            if ($closed.Contains($g)) {
                return [pscustomobject]@{ State = "CLOSED/" + $GLYPH_NAME[$g]; Why = ""; Protects = $true; Plain = $false; Unknown = "" }
            }
        }
        foreach ($p in $(if (-not $openAnywhere.Count) { $LANDED_BANNER })) {
            if ([regex]::IsMatch($lead, $p)) {
                # Quote the banner's own sentence back, so the verdict carries the observation it
                # rests on rather than a label the reader must take on trust.
                $line = ($lead -split "`n" | Where-Object { [regex]::IsMatch($_, $p) } | Select-Object -First 1)
                $why = (($line -replace '^\s*>\s*', '') -replace '\*', '').Trim()
                return [pscustomobject]@{ State = "LANDED-BANNER"; Why = $why; Protects = $true; Plain = $false; Unknown = "" }
            }
        }
    }
    $state = if ($open.Count) { "OPEN/" + $GLYPH_NAME[$open[0]] }
             elseif ($unknown.Count) { "UNKNOWN-STATUS/" + $unknown[0] }
             elseif ($openAnywhere.Count) { "OPEN-IN-PROSE/" + $GLYPH_NAME[$openAnywhere[0]] }
             else { "NO-BANNER" }
    # A PLAIN OPEN reads as one open status: an OPEN line, and no closed or unknown symbol opening
    # another banner line.
    [pscustomobject]@{ State = $state; Why = ""; Protects = $false
        Plain = [bool]($open.Count -and -not $closedSeen -and -not $unknown.Count)
        Unknown = "$($unknown | Select-Object -First 1)" }
}

# ---------------------------------------------------------------------------------------------
# Delivery citations. COLLECTED AND PRINTED, NEVER SCORED -- see .NOTES.
# ---------------------------------------------------------------------------------------------
# A SIBLING CITATION IS STILL A CITATION, AND THIS FOUND NONE OF THEM (BACKLOG #1347).
#
# The old query was `--grep="BACKLOG #$ItemKey"`, which matches only when the item is the one
# carrying the prefix. The house form writes the prefix ONCE -- `(BACKLOG #1319, #1322, #1323,
# #1331)` -- so three of those four were invisible here, and the failure direction is the expensive
# one: work that landed reads as never delivered, and a dispatcher hands a builder a finished item.
# The control is `df8acc95`, the commit that misled two seats into holding three claims for landed
# work.
#
# TWO STAGES, because neither alone is right. git finds CANDIDATES by the number, which is cheap and
# has good recall; the scoped regex then decides whether the number is really a backlog citation.
# Doing it in one `--grep` is what forces the choice between missing siblings and matching anything.
#
# THE SCOPE IS THE PARENTHETICAL, and that is what keeps a squash suffix out. A landed subject reads
# `(BACKLOG #1040) (#547)`; a rule that took every `#N` after the BACKLOG token would report #547 as
# a delivery of item 547. Measured over `git log --all` on 2026-08-25: unscoped calls 641 subjects
# multi-item, parenthetical-scoped calls 38 of 1070.
#
# STILL COLLECTED AND PRINTED, NEVER SCORED -- see .NOTES. This widens RECALL of a display; it does
# not turn a citation into proof of delivery, which the .NOTES block explains at length it is not.
function Get-Citations([string]$ItemKey) {
    if ($ItemKey -notmatch '^\d+$') { return @() }
    # Inside a `(BACKLOG #... )` group, or after a bare `BACKLOG #` token with no parenthetical, and
    # not labelled `PR #N`. The token is `BACKLOG #`, never the bare word: `docs(backlog): file #1754`
    # cites nothing a `BACKLOG #1754` grep can find. scripts/hooks/claim_check.py counts a subject's
    # items by THIS rule and refuses any other `#N` at commit time (BACKLOG #1347), so the two must
    # stay in step: change one, change the other.
    $notPr = "(?<!\b(?:PR|pull request)\s*)"
    $inParen = [regex]"(?i)\(\s*BACKLOG\s+(?=#[0-9])[^)]*?$notPr#$ItemKey\b[^)]*\)"
    $afterTok = [regex]"(?i)\bBACKLOG\s+(?=#[0-9])[^()]*?$notPr#$ItemKey\b"
    # Candidates: any message line holding `#N` with no digit after it. The query names the number
    # ALONE because git's --grep matches one LINE at a time while %s joins a wrapped first paragraph
    # into one subject, so a sibling the wrap put on line 2 has no BACKLOG token on its own line. It
    # reads the BODY too, so a candidate is not yet a citation: the subject rules above decide, and
    # they drop a bare squash suffix `(#N)` and a body-only mention. NO --max-count, then
    # (BACKLOG #7562): a cap of 40 raw candidates let 40 newer non-citations hide every real
    # delivery. The cap of five is applied to FILTERED rows, and Select-Object -First stops git once
    # it has them. A display, so a git that was stopped or failed yields fewer rows, never a throw.
    $PSNativeCommandUseErrorActionPreference = $false
    @(& git -C $repo log --format="%h%x09%s" --grep="#$ItemKey([^0-9]|`$)" -E $mainSha 2>$null |
        ForEach-Object {
            $p = $_ -split "`t", 2
            if ($p.Count -eq 2 -and ($inParen.IsMatch($p[1]) -or $afterTok.IsMatch($p[1]))) {
                [pscustomobject]@{ commit = $p[0]; subject = $p[1] }
            }
        } | Select-Object -First 5)
}

# The REGISTERED worktrees -- a different set from the directories that exist. A claim pointing at a
# directory that is gone but still registered is HALF A REMOVAL: prune-merged.ps1 completes it and
# releases as it goes, and stepping in front of that here would skip its merged-and-clean proof.
$registered = @{}
foreach ($line in (& git -C $repo worktree list --porcelain)) {
    if ($line -like 'worktree *') { $registered[(ConvertTo-Norm $line.Substring(9))] = $true }
}

$rows = @()
# A COPY of claim.ps1's ConvertTo-KeyFile, which cannot be dot-sourced because it runs on load.
# tests/test_coord_claim_adjudicate.py holds the two bodies equal. It names the file a -Key is
# written under, which is all an unreadable claim leaves to filter on.
function ConvertTo-KeyFile([string]$Key) {
    $safe = ($Key.Trim().ToLowerInvariant() -replace '[^a-z0-9._-]+', '-').Trim('-')
    if (-not $safe) { throw "Key '$Key' reduces to nothing usable -- pick something with letters or digits." }
    $safe
}
# A -Key that folds to nothing names no file, so no unreadable claim matches it: $null equals no
# BaseName, not even the empty one of a file named `.json`.
$keyFile = $null
if ($Key) { try { $keyFile = ConvertTo-KeyFile $Key } catch { $keyFile = $null } }
$files = @(Get-ChildItem -LiteralPath $claimsDir -Filter *.json -File -EA SilentlyContinue | Sort-Object Name)
foreach ($f in $files) {
    $k = $f.BaseName
    try { $c = Read-CoordText $f.FullName | ConvertFrom-Json -EA Stop }
    catch {
        # An unreadable claim belongs to the registry, not to any worktree. claim_check.py reads a
        # malformed claim as UNCLAIMED, so the key is ALREADY ungated -- deleting the file would hide
        # that rather than fix it. Under -Key only the file name is left to filter on, so it is
        # compared with the name claim.ps1's ConvertTo-KeyFile gives that key (BACKLOG #7563).
        if ($Key -and $k -ne $keyFile) { continue }
        $rows += [pscustomobject]@{ key = $k; holder = ""; branch = ""; note = ""; item = ""
            banner = ""; citations = @(); verdict = "UNREADABLE"; why = $_.Exception.Message }
        continue
    }

    $k = if ($c.key) { [string]$c.key } else { $f.BaseName }
    if ($Key -and $k -ne $Key) { continue }
    $holder = ConvertTo-Norm ([string]$c.worktree)
    $branch = [string]$c.branch
    $note = [string]$c.note

    # A record from ANOTHER machine names a path on that machine's disk, so Test-Path here says
    # nothing about it (docs/COORD-SHARED-ROOT.md). It reads as held, never as gone or stranded. No
    # `host` field means this machine: every record written before the field was written here.
    if (-not (Test-CoordRecordIsHere $c)) {
        $recHost = Get-CoordRecordHost $c
        if (-not $IncludeHeld) {
            $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
                item = ""; banner = ""; citations = @(); verdict = "ELSEWHERE"
                why = "ON $recHost -- not checkable here; adjudicate it from that machine" }
            continue
        }
        # -IncludeHeld adjudicates against the banner alone, which no machine's disk decides.
        $exists = $true
    }
    else { $exists = $holder -and (Test-Path -LiteralPath $holder) }
    if ($exists -and -not $IncludeHeld) {
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = ""; banner = ""; citations = @(); verdict = "HELD"
            why = "holder directory exists -- the claim is doing its job and the question does not arise" }
        continue
    }
    if (-not $exists -and $holder -and $registered.ContainsKey($holder)) {
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = ""; banner = ""; citations = @(); verdict = "STRANDED-REGISTERED"
            why = "directory gone but the worktree is still registered -- run prune-merged.ps1, which releases as it removes" }
        continue
    }

    # The raw reading alone says whether the key names an item; the normalised one only adds copies.
    $rawBlocks = @(Get-ItemBlock $k 'raw')
    $normBlocks = @(Get-ItemBlock $k 'norm')
    $blocks = if ($rawBlocks.Count) { @($rawBlocks) + @($normBlocks) } else { @() }
    # @() re-wraps what PowerShell unrolled on return. Without it a SINGLE citation reaches
    # ConvertTo-Json as a bare object rather than a one-element array, so a JSON consumer that
    # iterates `citations` gets field NAMES when there is one hit and records when there are two --
    # a shape that changes with the data is worse than one that is always awkward.
    $cites = @(Get-Citations $k)

    if (-not $blocks.Count) {
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = ""; banner = ""; citations = $cites; verdict = "NO-ITEM"
            why = "'$k' names no item in the backlog namespace on $ledgerAt -- this instrument does not reach it, which is not a finding about the work" }
        continue
    }

    # Every copy in both readings is judged, and the first that does not protect the item decides
    # (item 2). The count is the larger reading's: most copies stand once in each reading, but a
    # zero-padded or non-ASCII-digit heading, or one after a U+2028, stands only in the normalised one.
    $judged = @(foreach ($b in $blocks) {
            $s = Get-BannerState $b.Text $b.Mode
            [pscustomobject]@{ File = $b.File; State = $s.State; Why = $s.Why; Protects = $s.Protects; Plain = $s.Plain; Unknown = $s.Unknown }
        })
    $holding = @($judged | Where-Object { -not $_.Protects })
    $nCopies = [Math]::Max($rawBlocks.Count, $normBlocks.Count)
    $copies = if ($nCopies -gt 1) {
        " (the item stands $nCopies times, in " + ((@($judged | ForEach-Object File) | Select-Object -Unique) -join ', ') + ", and every copy is read)"
    } else { "" }

    if (-not $holding.Count -and -not @($rawBlocks | Where-Object { $namingFiles.Contains($_.File) }).Count) {
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = ""; banner = ""; citations = $cites; verdict = "NO-ITEM"
            why = "'$k' stands on $ledgerAt in $((@($rawBlocks | ForEach-Object File) | Select-Object -Unique) -join ', '), and another backlog file there has the same name apart from case, so this tool does not release on it. Rename files in the ledger so no two names differ only in case, then adjudicate again" }
    }
    elseif (-not $holding.Count) {
        $bannerState = $judged[0].State; $bannerWhy = $judged[0].Why
        $quote = if ($bannerWhy) { ": `"" + $bannerWhy.Substring(0, [Math]::Min(140, $bannerWhy.Length)) + "`"" } else { "" }
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = $judged[0].File; banner = $bannerState
            citations = $cites; verdict = "SUPERSEDED"
            why = "the item's banner on $ledgerAt already protects it ($bannerState)$quote$copies -- that protection travels to every checkout and this machine-local claim does not" }
    }
    else {
        # BOTH copies of the branch, spelled in full (BACKLOG #7563). Probing the local branch first and
        # alone let a stale local copy at main read "no commit" while origin held the unmerged work,
        # and a bare name resolves to a tag of that name first. Copies with one tip are one copy;
        # diverged copies are each counted and named, so neither is hidden behind the other.
        # for-each-ref lists the refs that exist and exits 0 either way, so a missing copy is not a
        # native-command failure; it also matches under a `/` boundary, hence the exact compare.
        $tips = [ordered]@{}
        if ($branch) {
            $want = @("refs/heads/$branch", "refs/remotes/origin/$branch")
            foreach ($line in @(& git -C $repo for-each-ref --format='%(refname) %(objectname)' @want)) {
                $ref, $sha = $line -split ' ', 2
                if (($want -ccontains $ref) -and ($tips.Values -notcontains $sha)) { $tips[$ref] = $sha }
            }
        }
        # A count git could not produce says so: `[int]` of no output is 0, which would assert that
        # the copy carries nothing.
        $parts = @(foreach ($ref in $tips.Keys) {
                $n = "$(& git -C $repo rev-list --count "$mainSha..$ref" 2>$null)".Trim()
                $ok = ($LASTEXITCODE -eq 0) -and ($n -match '^\d+$')
                [pscustomobject]@{ Ref = $ref; Zero = ($ok -and [int]$n -eq 0)
                    Text = if ($ok) { "$n commit(s) $mainRef lacks" } else { "commits git rev-list could not count" } }
            })
        $aheadTxt = if (-not $branch) { "the claim records no branch" }
                    elseif (-not $parts.Count) { "branch '$branch' is on neither this clone nor origin" }
                    elseif ($parts.Count -gt 1) { "'$branch' carries " + (@($parts | ForEach-Object { "$($_.Text) at $($_.Ref)" }) -join ' and ') }
                    elseif ($parts[0].Zero) { "'$branch' carries no commit $mainRef lacks" }
                    else { "'$branch' carries $($parts[0].Text)" }
        # EACH KEY SAYS WHAT HOLDS IT (BACKLOG #5480, Lander hold on 64695101cd3). The copies note is
        # this key's own and names each file's state, so a branch roll-up cannot lend one key's copies
        # to another. A PLAIN OPEN is a hold where every copy, in both readings, reads as one
        # open status (Get-BannerState's Plain). Nothing protects it, and the branch decision
        # applies. Every other hold -- at least an unknown symbol, a closed symbol beside an open
        # one, an open symbol only in prose, no status line, or copies and readings that disagree --
        # is a ledger row that does not read as one status. The vault's backlog_status_check.py
        # reports a row with no status, or with both, as an error in the row. So the text names the
        # cause and the remedy, correcting the row, and says nothing about the work or the branch.
        $byFile = New-OrdinalMap
        foreach ($j in $judged) {
            if (-not $byFile.Contains($j.File)) { $byFile[$j.File] = [System.Collections.Generic.List[string]]::new() }
            if (-not $byFile[$j.File].Contains($j.State)) { $byFile[$j.File].Add($j.State) }
        }
        # A file's distinct states, across its copies and both readings.
        $perFile = @(foreach ($cf in $byFile.Keys) { "$cf reads " + ($byFile[$cf] -join ' and ') })
        $copiesOwn = if ($nCopies -gt 1) { " (the item stands $nCopies times: " + ($perFile -join '; ') + "; every copy is read)" } else { "" }
        $unknownCopy = @($judged | Where-Object { $_.Unknown })
        $plain = -not @($judged | Where-Object { -not $_.Plain }).Count
        $tail = "so the key is unclaimable by any future session while nothing on $ledgerAt protects it"
        if (-not $plain) {
            $cause = if ($holding.Count -lt $judged.Count) {
                "its copies or readings disagree (" + ($perFile -join '; ') + "), and a release needs every one to protect the item"
            } elseif (-not $unknownCopy.Count) {
                "in at least one copy or reading, no banner line opens with an open status symbol, or one opens with a closed status symbol that does not release the item (" + ($perFile -join '; ') + ")"
            } else {
                "a banner line opens with $($unknownCopy[0].Unknown), a symbol in Unicode's Other Symbol category outside this tool's status and decoration lists, which holds the item whatever else the banner says"
            }
            $tail = "$cause. Correct the ledger row on $ledgerAt so every copy carries the item's true status, open or closed, in one line the ledger grammar reads"
            if ($unknownCopy.Count) {
                $tail += ", or, where the vault has adopted $($unknownCopy[0].Unknown) as a status, add it to the status lists in this script and in owed_ledger_acts.py"
            }
            $tail += ", then adjudicate again"
        }
        $own = "reads $($holding[0].State) in $($holding[0].File) on $ledgerAt$copiesOwn"
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = $holding[0].File; banner = $holding[0].State; citations = $cites; verdict = "BLOCKING"
            why = "item $own and $aheadTxt -- $tail"
            _own = $own; _ahead = $aheadTxt; _plain = $plain; _tail = $tail }
    }
}

# ---------------------------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------------------------
if ($Json) {
    [pscustomobject]@{
        scanned   = $true
        # The reference every VERDICT was read against, which is the ledger's (BACKLOG #5480 item 6).
        # Under -LedgerRepo this repository's main decides only the ahead counts and the citations,
        # and `sources.engine` names it.
        reference = $ledgerRef
        applied   = $false
        sources   = [pscustomobject]@{
            claims  = $claimsDir
            backlog = $corpusFiles
            # The repository, ref and pinned SHA every namespace read took, so a report names the
            # ledger it was read against rather than leaving the reader to assume this repository.
            ledger  = [pscustomobject]@{ repo = $ledgerRoot; reference = $ledgerRef; sha = $ledgerSha }
            engine  = [pscustomobject]@{ repo = $repo; reference = $mainRef; sha = $mainSha }
        }
        counts    = [pscustomobject]@{
            total      = $rows.Count
            superseded = @($rows | Where-Object verdict -eq 'SUPERSEDED').Count
            blocking   = @($rows | Where-Object verdict -eq 'BLOCKING').Count
            noitem     = @($rows | Where-Object verdict -eq 'NO-ITEM').Count
            held       = @($rows | Where-Object verdict -eq 'HELD').Count
            elsewhere  = @($rows | Where-Object verdict -eq 'ELSEWHERE').Count
            other      = @($rows | Where-Object { $_.verdict -in @('UNREADABLE', 'STRANDED-REGISTERED') }).Count
        }
        # The underscored fields carry the roll-up's pieces of `why`; the document keeps its shape.
        claims    = @($rows | Select-Object -Property * -ExcludeProperty _own, _ahead, _plain, _tail)
    } | ConvertTo-Json -Depth 6
    exit 0
}

if (-not $mainIsRemote) {
    if ($LedgerRepo) {
        # The banners came from the ledger checkout's origin/main, which has no fallback.
        Write-Host "WARNING: origin/main is not present on this clone; the ahead counts and citations below were taken against LOCAL main." -ForegroundColor Yellow
    }
    else {
        Write-Host "WARNING: origin/main is not present on this clone; every verdict below was taken against LOCAL main." -ForegroundColor Yellow
        Write-Host "         A banner that has landed but not been fetched reads as absent, which HOLDS releasable claims." -ForegroundColor Yellow
    }
    Write-Host ""
}

Write-Host "CLAIM ADJUDICATION -- per key, against the durable protection on $ledgerRef" -ForegroundColor Cyan
Write-Host "  claims  : $claimsDir"
Write-Host "  ledger  : $ledgerRoot at $ledgerRef $ledgerSha"
Write-Host "  backlog : $($corpusFiles -join ', ')"
Write-Host "  writes  : NONE. This tool has no -Apply. The release lines below are for you to run."
Write-Host ""

$sup = @($rows | Where-Object verdict -eq 'SUPERSEDED')
$blk = @($rows | Where-Object verdict -eq 'BLOCKING')
$nit = @($rows | Where-Object verdict -eq 'NO-ITEM')
$oth = @($rows | Where-Object { $_.verdict -in @('UNREADABLE', 'STRANDED-REGISTERED') })
$hld = @($rows | Where-Object verdict -eq 'HELD')
$els = @($rows | Where-Object verdict -eq 'ELSEWHERE')

Write-Host "SUPERSEDED  $($sup.Count)   -- origin/main already protects the item; the claim adds nothing and can go" -ForegroundColor Green
Write-Host "BLOCKING    $($blk.Count)   -- not every copy of the item protects it on $ledgerRef, so the claim stays; each key below says what holds it" -ForegroundColor Yellow
Write-Host "NO-ITEM     $($nit.Count)   -- key names no item this instrument can release on; each key below says why"
if ($oth.Count) { Write-Host "OTHER       $($oth.Count)   -- unreadable, or a half-finished removal prune-merged.ps1 owns" }
if ($hld.Count) { Write-Host "HELD        $($hld.Count)   -- holder exists; not adjudicated" }
if ($els.Count) { Write-Host "ELSEWHERE   $($els.Count)   -- held on another machine; not checkable here, not adjudicated" }
Write-Host ""

if ($sup.Count) {
    Write-Host "-- SUPERSEDED ------------------------------------------------------------------" -ForegroundColor Green
    foreach ($r in $sup) {
        Write-Host ("  {0,-18} {1}   [{2}]" -f $r.key, $r.banner, $r.item) -ForegroundColor Green
        Write-Host ("  {0,-18} {1}" -f "", $r.why)
        # Single-quoted, so a path holding a space, `$` or a backtick pastes as one literal argument.
        # Every character PowerShell reads as a single quote is doubled, the curly ones included.
        Write-Host ("  {0,-18} pwsh -NoProfile -File '{1}' -Release {2} -Force" -f "", ($claimTool -replace '[''\u2018-\u201B]', '$0$0'), $r.key) -ForegroundColor Cyan
        Write-Host ""
    }
}

if ($blk.Count) {
    Write-Host "-- BLOCKING, grouped by branch: the decision is per BRANCH, not per key ---------" -ForegroundColor Yellow
    # The roll-up is the point. Twenty stranded keys were six branch decisions on 2026-08-18, and a
    # per-key list hides that one "land it or abandon it" call clears nine of them at once.
    # EACH KEY ON ITS OWN LINE, with its own state, file and copies (BACKLOG #5480, Lander hold on
    # 64695101cd3): printing the first key's sentence for the whole branch lent one key's copies and
    # state to the others. The branch's commit count is the branch's, so it prints once.
    $keyLines = {
        param($r, [string]$Lead)
        Write-Host ("      {0,-18} {1}" -f $r.key, $(if ($Lead) { "$Lead; item $($r._own)" } else { $r._own }))
        if (-not $r._plain) { Write-Host ("      {0,-18} {1}" -f "", $r._tail) }
    }
    # A claim that records no branch has no branch decision, so those keys are never grouped into one
    # (BACKLOG #7563): each is listed on its own below.
    foreach ($grp in ($blk | Where-Object branch | Group-Object branch | Sort-Object Count -Descending)) {
        $keys = (@($grp.Group | ForEach-Object { $_.key }) | Sort-Object) -join ', '
        $plural = if ($grp.Count -eq 1) { "" } else { "s" }
        Write-Host ("  {0}" -f $grp.Name) -ForegroundColor Yellow
        Write-Host ("      {0} key{1}: {2}" -f $grp.Count, $plural, $keys)
        Write-Host ("      {0}" -f $grp.Group[0]._ahead)
        foreach ($r in ($grp.Group | Sort-Object key)) { & $keyLines $r "" }
        # The branch decision covers only the keys a plain OPEN holds; the others wait on their row.
        $open = @($grp.Group | Where-Object { $_._plain } | ForEach-Object { $_.key } | Sort-Object)
        if ($open.Count -eq $grp.Count) {
            Write-Host ("      one decision for the branch -- land it, or abandon it and release all {0}." -f $grp.Count)
        }
        elseif ($open.Count) {
            Write-Host ("      for the {0} key(s) that read as one open status ({1}), one decision for the branch -- land it, or abandon it and release them; the others wait on their ledger row." -f $open.Count, ($open -join ', '))
        }
        else { Write-Host "      no branch decision until each ledger row above is corrected." }
        Write-Host ""
    }
    $noBranch = @($blk | Where-Object { -not $_.branch })
    if ($noBranch.Count) {
        Write-Host "  (no branch recorded) -- no branch decision applies; adjudicate each key on its own" -ForegroundColor Yellow
        foreach ($r in $noBranch) { & $keyLines $r $r._ahead }
        Write-Host ""
    }
}

if ($nit.Count) {
    Write-Host "-- NO-ITEM ---------------------------------------------------------------------"
    foreach ($r in $nit) { Write-Host ("  {0,-18} {1}" -f $r.key, $r.why) }
    Write-Host ""
}

if ($oth.Count) {
    Write-Host "-- OTHER -----------------------------------------------------------------------"
    foreach ($r in $oth) { Write-Host ("  {0,-18} {1}: {2}" -f $r.key, $r.verdict, $r.why) }
    Write-Host ""
}

Write-Host "Read SUPERSEDED as a floor on what is safe to release, never as a ceiling on what has landed."
Write-Host "Every other verdict is a question this instrument could not close, not a finding that the work is live."
