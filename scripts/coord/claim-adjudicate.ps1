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
                     AND its banner there already protects it.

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
      unmerged commits is reported as blocking, never as available. A landing phrase stands in for
      a status only where NO status line stands: an explicit OPEN line is the vault's own verdict,
      and outranks it (BACKLOG #5480 item 1). A row in both ledger files is OPEN if either copy is,
      as owed_ledger_acts.py reads the ledger, and a banner-shaped line in the item's opening
      blockquote can hold the claim when it carries a symbol this copy of the grammar does not know
      (items 2 and 3). Test-UnknownGlyph below is the source of record for which lines and symbols,
      and its comments note where the Python reader differs.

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
    on the stub. A -LedgerRepo that shows it is a checkout of THIS repository refuses too, on at
    least these signs: the same origin URL in the spellings it folds together, the same git directory, or this
    repository's messagefoundry/__main__.py in its origin/main tree. One that shows none of them is
    not thereby proven to be the vault. A ledger checkout with no recorded fetch of its origin/main
    in the last day draws a warning, and the report prints when it last fetched: a stale one can
    show a row reopened since as CLOSED (BACKLOG #5480 item 10).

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
    [string]$LedgerRepo = ""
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
# this one, or the ledger checkout -LedgerRepo names.
#
# $Consequence replaces the "namespace" sentence for a read that is not of the namespace: under
# -LedgerRepo this repository's ref holds only the branches and the citations (BACKLOG #5480 item 11).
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
    "cannot count any branch's commits or collect any citation against a reference that was not read"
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
# A remote URL as a comparable key: the scheme, the user and a trailing .git dropped, a file URL
# read as its path, so https, scp and file spellings of one remote compare equal.
function ConvertTo-UrlKey([string]$Url) {
    $u = [Uri]::UnescapeDataString($Url.Trim()).ToLowerInvariant() -replace '\\', '/'
    if (-not $u) { return "" }
    $u = $u -replace '^[a-z][a-z0-9+.-]*://', '' -replace '^/([a-z]:/)', '$1' -replace '^[^@/]+@', '' -replace '^([^/:]+):(?!/)', '$1/'
    ($u.TrimEnd('/') -replace '\.git$', '').TrimEnd('/')
}

# Which repository a checkout is a clone of, as that key, with insteadOf expanded (`git remote
# get-url` does). "" when it has no origin, which the caller reads as "cannot tell", never as
# "different".
function Get-OriginKey([string]$In) {
    $PSNativeCommandUseErrorActionPreference = $false
    ConvertTo-UrlKey "$(& git -C $In remote get-url origin 2>$null)"
}

# When the checkout last fetched its origin/main, or $null when nothing records it. Two records, the
# newer taken: FETCH_HEAD, written by an ordinary fetch even when nothing changed, counted only
# where a line holds `main` from origin's URL at the very commit origin/main is pinned to (a fetch
# of main by URL or from another remote writes it too, and moves no remote-tracking ref); and the
# remote-tracking ref's reflog, written when a fetch, a clone or a push moved it. FETCH_HEAD is the
# checkout's own, so a fetch run in a sibling worktree that moved nothing is not seen: that reads
# older, the warning's safe direction. A display and a warning, so a git that fails here yields
# $null, never a throw.
function Get-LastFetch([string]$In, [string]$OriginKey, [string]$PinnedSha) {
    $PSNativeCommandUseErrorActionPreference = $false
    $times = @()
    $fetchHead = "$(& git -C $In rev-parse --path-format=absolute --git-path FETCH_HEAD 2>$null)".Trim()
    if ($OriginKey -and $fetchHead -and (Test-Path -LiteralPath $fetchHead -PathType Leaf)) {
        $heldMain = @(Get-Content -LiteralPath $fetchHead -EA SilentlyContinue | Where-Object {
                $_ -match "^(?<sha>[0-9a-f]+)\t[^\t]*\tbranch 'main' of (?<url>.+)$" -and
                $Matches['sha'] -eq $PinnedSha -and (ConvertTo-UrlKey $Matches['url']) -eq $OriginKey
            }).Count
        if ($heldMain) { $times += (Get-Item -LiteralPath $fetchHead).LastWriteTimeUtc }
    }
    $sel = "$(& git -C $In reflog show -n 1 --date=unix --format=%gd refs/remotes/origin/main 2>$null)".Trim()
    if ($sel -match '@\{(\d+)\}$') { $times += [DateTimeOffset]::FromUnixTimeSeconds([long]$Matches[1]).UtcDateTime }
    if (-not $times.Count) { return $null }
    @($times | Sort-Object -Descending)[0]
}

$ledgerFetched = $null
if ($LedgerRepo) {
    $ledgerPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LedgerRepo)
    $ledgerRoot = (@(Invoke-NamespaceGit $ledgerPath @('rev-parse', '--path-format=absolute', '--show-toplevel') "-LedgerRepo $ledgerPath as a git repository" "not read") -join '').Trim()
    $remedy = " Check that -LedgerRepo names a checkout of the ledger repository (the vault)."

    $ledgerPinned = Resolve-PinnedMain $ledgerRoot

    # A CHECKOUT OF THIS REPOSITORY IS NOT THE LEDGER (BACKLOG #5480 item 10). Its origin/main holds
    # the stub, which refuses below, but a clone not fetched since 2026-09-13 still holds the ledger
    # as it stood then, and every banner read there would be that old. Three signs, any one refusing
    # before a banner is read: the same origin, in the spellings ConvertTo-UrlKey folds together;
    # the same git directory (a worktree of this clone); or this repository's own engine package in
    # the tree the ledger would be read from, which catches a clone whose origin is spelled in a way
    # no key here matches. A ledger checkout that shows none of them is still not proven to be the
    # vault.
    $engineKey = Get-OriginKey $repo
    $ledgerKey = Get-OriginKey $ledgerRoot
    $sameOrigin = $engineKey -and ($engineKey -eq $ledgerKey)
    $commonOf = { param($p) ConvertTo-Norm "$(& git -C $p rev-parse --path-format=absolute --git-common-dir 2>$null)".Trim() }
    $engineCommon = & $commonOf $repo
    $sameDir = $engineCommon -and ($engineCommon -eq (& $commonOf $ledgerRoot))
    $engineMark = 'messagefoundry/__main__.py'
    $sameTree = [bool]"$(& git -C $ledgerRoot ls-tree --name-only $ledgerPinned.Sha -- $engineMark 2>$null)".Trim()
    if ($sameOrigin -or $sameDir -or $sameTree) {
        $how = if ($sameDir) { "shares this checkout's git directory" }
               elseif ($sameOrigin) { "has the same origin ($engineKey)" }
               else { "carries this repository's $engineMark at origin/main" }
        throw ("-LedgerRepo $ledgerRoot $how, so it is a checkout of the same repository as this one, " +
            "not of the ledger's. The ledger left this repository on 2026-09-13: its origin/main holds a stub, " +
            "or on a clone not fetched since, the ledger as it stood then. Refusing rather than read those " +
            "banners as the ledger's.$remedy")
    }

    # One token, so the BLOCKING roll-up's strip of the why-string's lead stays anchored.
    $ledgerAt = "ledger:$($ledgerPinned.Ref)@$($ledgerPinned.Sha.Substring(0, [Math]::Min(12, $ledgerPinned.Sha.Length)))"

    # A STALE LEDGER CHECKOUT ERRS BOTH WAYS (BACKLOG #5480 items 5 and 10). A banner it has not fetched
    # reads as absent, which holds a claim that could go; a row reopened since its last fetch still
    # reads CLOSED there, which prints a release line for open work. Nothing here can tell how far
    # behind it is, so the report says when it last fetched and warns past a day. A warning, not a
    # refusal: the remote may be unreachable, and the report is still the best reading there is.
    $ledgerFetched = Get-LastFetch $ledgerRoot $ledgerKey $ledgerPinned.Sha
    if (-not $ledgerFetched -or $ledgerFetched -lt [DateTime]::UtcNow.AddHours(-24)) {
        $when = if ($ledgerFetched) { "last at $($ledgerFetched.ToString('u'))" } else { "with no record of any fetch" }
        [Console]::Error.WriteLine(("claim-adjudicate.ps1: WARNING -- the ledger checkout $ledgerRoot fetched origin/main " +
            "$when, not in the last 24 hours. A row reopened since then still reads CLOSED there, and " +
            "this report would print a release line for it. Fetch the ledger checkout and run again."))
    }
}
else {
    $ledgerRoot = $repo; $ledgerPinned = $pinned; $ledgerAt = $mainRef
    $remedy = (" The ledger lives in the maintainer-internal repository (the vault) since " +
        "2026-09-13, and docs/BACKLOG.md here is a stub: pass -LedgerRepo <vault checkout> to read it there.")
}
$ledgerRef = $ledgerPinned.Ref; $ledgerSha = $ledgerPinned.Sha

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
# items into NO-ITEM the same way.
$itemHeading = '(?m)^##\s+\d+\.\s'
$corpus = @{}
foreach ($bf in $backlogFiles) {
    $text = (Invoke-NamespaceGit $ledgerRoot @('show', "${ledgerSha}:$bf") "${ledgerRef}:$bf in $ledgerRoot" "only partly read") -join "`n"
    if ($text -match $itemHeading) { $corpus[$bf] = $text }
}
if (-not $corpus.Count) {
    throw ("no backlog item heading found in the backlog file(s) on $ledgerRef ($ledgerSha) in " +
        "$ledgerRoot ($($backlogFiles -join ', ')), so there is no ledger there to adjudicate any " +
        "key against. Refusing rather than report every key NO-ITEM.$remedy")
}
$corpusFiles = @($corpus.Keys | Sort-Object)

# The status vocabulary is backlog_status_check.py's, not this file's. Held as codepoints so the
# source stays readable on a console that cannot render them.
$CLOSED_GLYPH = [ordered]@{}
$CLOSED_GLYPH[[char]::ConvertFromUtf32(0x2705)]  = "shipped"
$CLOSED_GLYPH[[char]::ConvertFromUtf32(0x26D4)]  = "declined"
$CLOSED_GLYPH[[char]::ConvertFromUtf32(0x1FAA6)] = "retired"
$OPEN_GLYPH = [ordered]@{}
$OPEN_GLYPH[[char]::ConvertFromUtf32(0x1F522)] = "prioritized"
$OPEN_GLYPH[[char]::ConvertFromUtf32(0x1F6A7)] = "in progress"
# The decorative glyphs that open blockquote lines in the vault ledger and are not statuses:
# owed_ledger_acts.py's `_DECORATION`, which records where it was measured.
# tests/test_coord_claim_adjudicate.py holds these three sets equal to that file's (BACKLOG #5480
# item 9, declined as a shared parser: that would make this tool load a Python module).
$DECORATION_CODEPOINTS = @(0x26A0, 0x1F6E0, 0x1F4CC, 0x1F4D0, 0x2B06, 0x1F50E, 0x1F7E2, 0x1F536, 0x1F9ED, 0x1F512, 0x1F501, 0x2B50)
$DECORATION = @($DECORATION_CODEPOINTS | ForEach-Object { [char]::ConvertFromUtf32($_) })

# A STATUS IS A LINE THAT OPENS WITH ONE: `> `, the glyph, an optional variation selector, a space --
# owed_ledger_acts.py's `_BANNER`, restating the vault ledger's grammar. A glyph anywhere else in the
# banner run is decoration or prose, and the vault ledger uses the declined glyph that way inside
# items that are open (measured 2026-11-19: "not started. <declined glyph> OPEN ON EVERY GATE
# MEASURED"). Matching it anywhere read those items CLOSED and printed a release line for open work.
# It is matched ONE LINE AT A TIME, as the vault grammar reads it: run over the joined banner, its
# trailing `\s` matched the newline, so a glyph alone on its line read as a status (item 4).
$STATUS_LINE = [regex]('^>\s(?<g>' + ((@($CLOSED_GLYPH.Keys) + @($OPEN_GLYPH.Keys) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\uFE0F?\s')
$OPEN_ALONE = [regex]('^>\s(?<g>' + ((@($OPEN_GLYPH.Keys) | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')' + [char]0xFE0F + '?\s*$')
# A line shaped like a banner whose first character, a whole code point, is outside ASCII:
# owed_ledger_acts.py's `_BANNER_SHAPE`, to catch a status the vault added after this copy.
$BANNER_SHAPE = [regex]'^>\s(?<g>[\uD800-\uDBFF][\uDC00-\uDFFF]|[^\x00-\x7F])'

# A do-not-rebuild banner is prose, so it is matched on the few phrasings that assert the LANDING
# ITSELF. A bare "do not build" is deliberately absent: a note reading "DO NOT BUILD half B" is
# scope, not a landing, and #340's claim says exactly that about work nobody has done. CASE MATTERS:
# the landing banners are written in capitals, while the vault ledger carries "do not rebuild the
# endpoint" and "do not rebuild them" as SCOPE inside open items (measured 2026-11-19). It stands in
# only where NO status line does (item 1): an OPEN status line is the vault's own verdict, and an
# open item may quote the phrase, as vault #1393 once quoted "DO NOT REBUILD" while open.
$LANDED_BANNER = @(
    'DO NOT REBUILD'
    'THE BUILD HAS LANDED'
    'ALREADY LANDED ON'
    'HAS LANDED ON `?origin/main'
)

# EVERY NUMBERED HEADING, INDEXED ONCE (BACKLOG #5480 item 8). A regex over the whole corpus per key
# cost about 1.5 s a key on the 35 MB vault ledger. One pass here records where each item's block
# starts and ends: from its `## N. ` heading to the next `## ` heading, the bounds the per-key search
# used. A number may stand more than once -- a row mid-move between the two files, or a duplicate in
# one -- and every copy is kept, because the verdict must read all of them (item 2). A number is
# keyed by its value, as owed_ledger_acts.py's int() keys it, so `## 072.` is a copy of row 72. Built
# on the first lookup, so a run whose every claim is HELD or ELSEWHERE never pays for it.
$itemIndex = $null
function ConvertTo-ItemNumber([string]$Digits) {
    $v = $Digits.TrimStart('0')
    if ($v) { $v } else { '0' }
}

function Get-ItemIndex {
    if ($null -ne $script:itemIndex) { return $script:itemIndex }
    $index = @{}
    # [0-9], not \d: .NET's \d takes any script's digits, which ConvertTo-ItemNumber cannot fold.
    foreach ($f in $corpusFiles) {
        $text = $corpus[$f]
        $heads = [regex]::Matches($text, '(?m)^##\s')
        # Two whole-text passes, merged here: a per-heading Match on the 40 MB string costs seconds a call under pwsh.
        $j = 0
        foreach ($m in [regex]::Matches($text, '(?m)^##\s+(?<n>[0-9]+)\.\s')) {
            # The next heading after this one's own `## N. `, as the per-key search measured it.
            while ($j -lt $heads.Count -and $heads[$j].Index -lt $m.Index + $m.Length) { $j++ }
            $end = if ($j -lt $heads.Count) { $heads[$j].Index } else { $text.Length }
            $n = ConvertTo-ItemNumber $m.Groups['n'].Value
            if (-not $index.ContainsKey($n)) { $index[$n] = [System.Collections.Generic.List[object]]::new() }
            $index[$n].Add([pscustomobject]@{ File = $f; Start = $m.Index; Length = $end - $m.Index })
        }
    }
    $script:itemIndex = $index
    $index
}

function Get-ItemBlock([string]$ItemKey) {
    # Every copy of the item -- its text and the file it came from -- or $null. Only a whole-number
    # key can name a backlog item; anything else belongs to a different namespace and must not be
    # pattern-matched into this one.
    if ($ItemKey -notmatch '^[0-9]+$') { return $null }
    $index = Get-ItemIndex
    $n = ConvertTo-ItemNumber $ItemKey
    if (-not $index.ContainsKey($n)) { return $null }
    , @($index[$n] | ForEach-Object {
            [pscustomobject]@{ File = $_.File; Text = $corpus[$_.File].Substring($_.Start, $_.Length) } })
}

function Test-UnknownGlyph([string]$Line) {
    # owed_ledger_acts.py's `_unknown_glyph`: a banner-shaped line that is not a status line and opens
    # with a symbol that is neither a status nor a known decoration (BACKLOG #5480 item 3).
    $shape = $BANNER_SHAPE.Match($Line)
    if (-not $shape.Success -or $STATUS_LINE.IsMatch($Line)) { return $false }
    $g = $shape.Groups['g'].Value
    $known = $CLOSED_GLYPH.Contains($g) -or $OPEN_GLYPH.Contains($g) -or ($DECORATION -ccontains $g)
    # OtherNotAssigned too: a symbol newer than this .NET's Unicode tables reads unassigned here
    # while Python, on a newer table, reads it as a symbol and holds.
    # A lone surrogate is no code point at all, so nothing can say it is not a status: it holds.
    try { $category = [Text.Rune]::GetUnicodeCategory([Text.Rune]::GetRuneAt($g, 0)) }
    catch [ArgumentException] { return $true }
    ($category -in @([Globalization.UnicodeCategory]::OtherSymbol, [Globalization.UnicodeCategory]::OtherNotAssigned)) -and -not $known
}

function Get-BannerState([string]$Lead) {
    # One copy's banner state and, for a landing phrase, the sentence it rests on. In order: a symbol
    # the grammar does not know holds; an OPEN status line is open; a CLOSED one is closed; a landing
    # phrase stands in where no status line does; else there is no banner.
    $lines = @($Lead -split "`n")
    $unknown = @($lines | Where-Object { Test-UnknownGlyph $_ })
    if ($unknown.Count) {
        # Named by code point, so the report says which symbol held the claim without printing it.
        $g = $BANNER_SHAPE.Match($unknown[0]).Groups['g'].Value
        $point = if ([char]::IsSurrogatePair($g, 0)) { [char]::ConvertToUtf32($g, 0) } else { [int]$g[0] }
        return [pscustomobject]@{ State = ("UNKNOWN-STATUS/U+{0:X4}" -f $point); Why = "" }
    }
    $status = @($lines | ForEach-Object { $s = $STATUS_LINE.Match($_); if ($s.Success) { $s.Groups['g'].Value } })
    # An OPEN glyph alone on its line is no status line to the vault grammar, but it still holds here:
    # the joined-banner match read it as OPEN before item 4, and dropping that hold would release.
    $status += @($lines | ForEach-Object { $s = $OPEN_ALONE.Match($_); if ($s.Success) { $s.Groups['g'].Value } })
    $openAt = @($status | Where-Object { $OPEN_GLYPH.Contains($_) })
    if ($openAt.Count) { return [pscustomobject]@{ State = "OPEN/" + $OPEN_GLYPH[$openAt[0]]; Why = "" } }
    foreach ($g in $CLOSED_GLYPH.Keys) {
        if ($status -contains $g) { return [pscustomobject]@{ State = "CLOSED/" + $CLOSED_GLYPH[$g]; Why = "" } }
    }
    foreach ($p in $LANDED_BANNER) {
        $line = @($lines | Where-Object { [regex]::IsMatch($_, $p) } | Select-Object -First 1)
        if ($line.Count) {
            # Quote the banner's own sentence back, so the verdict carries the observation it rests
            # on rather than a label the reader must take on trust.
            $why = (($line[0] -replace '^\s*>\s*', '') -replace '\*', '').Trim()
            return [pscustomobject]@{ State = "LANDED-BANNER"; Why = $why }
        }
    }
    [pscustomobject]@{ State = "NO-BANNER"; Why = "" }
}

function Get-LeadingQuote([string]$Block) {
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
        if ($l.Trim() -eq '') { continue }
        break
    }
    return ($out -join "`n")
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

    $blocks = Get-ItemBlock $k
    # @() re-wraps what PowerShell unrolled on return. Without it a SINGLE citation reaches
    # ConvertTo-Json as a bare object rather than a one-element array, so a JSON consumer that
    # iterates `citations` gets field NAMES when there is one hit and records when there are two --
    # a shape that changes with the data is worse than one that is always awkward.
    $cites = @(Get-Citations $k)

    if (-not $blocks) {
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = ""; banner = ""; citations = $cites; verdict = "NO-ITEM"
            why = "'$k' names no item in the backlog namespace on $ledgerAt -- this instrument does not reach it, which is not a finding about the work" }
        continue
    }

    # EVERY COPY MUST PROTECT THE ITEM (BACKLOG #5480 item 2). A row mid-move between the two ledger
    # files is OPEN if either copy is, as owed_ledger_acts.py reads it; taking the first file's copy
    # read the archive's CLOSED one and released a claim the live copy still needed. The verdict
    # rests on the first copy that does not protect the item, else on the first copy.
    # `item` is the deciding copy's file; `items` lists every copy's, as an array.
    $states = @($blocks | ForEach-Object { $s = Get-BannerState (Get-LeadingQuote $_.Text); $s | Add-Member File $_.File -PassThru })
    $protects = { param($s) $s.State -like 'CLOSED/*' -or $s.State -eq 'LANDED-BANNER' }
    $decider = @($states | Where-Object { -not (& $protects $_) } | Select-Object -First 1)
    if (-not $decider.Count) { $decider = @($states[0]) }
    $bannerState = $decider[0].State; $bannerWhy = $decider[0].Why
    $itemFile = $decider[0].File
    $itemFiles = @(@($blocks | ForEach-Object { $_.File }) | Select-Object -Unique)

    if (& $protects $decider[0]) {
        $quote = if ($bannerWhy) { ": `"" + $bannerWhy.Substring(0, [Math]::Min(140, $bannerWhy.Length)) + "`"" } else { "" }
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = $itemFile; items = $itemFiles; banner = $bannerState; citations = $cites; verdict = "SUPERSEDED"
            why = "the item's banner on $ledgerAt already protects it ($bannerState)$quote -- that protection travels to every checkout and this machine-local claim does not" }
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
        $rows += [pscustomobject]@{ key = $k; holder = $holder; branch = $branch; note = $note
            item = $itemFile; items = $itemFiles; banner = $bannerState; citations = $cites; verdict = "BLOCKING"
            why = "item reads $bannerState on $ledgerAt and $aheadTxt -- so the key is unclaimable by any future session while nothing on $ledgerAt protects it" }
    }
}

# ---------------------------------------------------------------------------------------------
# OUTPUT
# ---------------------------------------------------------------------------------------------
if ($Json) {
    [pscustomobject]@{
        scanned   = $true
        # The ref every verdict was read at, which under -LedgerRepo is the ledger's (BACKLOG #5480
        # item 6). This repository's, where the ahead counts and citations are read, is under sources.
        reference = $ledgerRef
        applied   = $false
        sources   = [pscustomobject]@{
            claims  = $claimsDir
            backlog = $corpusFiles
            # The repository, ref and pinned SHA every namespace read took, so a report names the
            # ledger it was read against rather than leaving the reader to assume this repository.
            # `fetched` is when that checkout last fetched its origin/main, null where nothing
            # records it or no -LedgerRepo was given.
            ledger  = [pscustomobject]@{ repo = $ledgerRoot; reference = $ledgerRef; sha = $ledgerSha
                fetched = if ($ledgerFetched) { $ledgerFetched.ToString('o') } else { $null } }
            engine  = [pscustomobject]@{ reference = $mainRef; sha = $mainSha }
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
        claims    = $rows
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
if ($LedgerRepo) {
    $fetchedTxt = if ($ledgerFetched) { "$($ledgerFetched.ToString('u')) (UTC)" } else { "no record of any fetch" }
    Write-Host "  fetched : $fetchedTxt -- the banners below are as of then"
}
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
Write-Host "BLOCKING    $($blk.Count)   -- nothing on origin/main protects the item, so the key is stuck: unclaimable AND unbuilt" -ForegroundColor Yellow
Write-Host "NO-ITEM     $($nit.Count)   -- key is outside the backlog namespace; this instrument does not reach it"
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
    # The why-string's "item reads <state> on <ref> and" lead, stripped from both listings below.
    $whyLead = '^item reads .+? on \S+ and '
    # A claim that records no branch has no branch decision, so those keys are never grouped into one
    # (BACKLOG #7563): each is listed on its own below.
    foreach ($grp in ($blk | Where-Object branch | Group-Object branch | Sort-Object Count -Descending)) {
        $keys = (@($grp.Group | ForEach-Object { $_.key }) | Sort-Object) -join ', '
        $plural = if ($grp.Count -eq 1) { "" } else { "s" }
        Write-Host ("  {0}" -f $grp.Name) -ForegroundColor Yellow
        Write-Host ("      {0} key{1}: {2}" -f $grp.Count, $plural, $keys)
        Write-Host ("      {0}" -f ($grp.Group[0].why -replace $whyLead, ''))
        Write-Host ("      one decision for the branch -- land it, or abandon it and release all {0}." -f $grp.Count)
        Write-Host ""
    }
    $noBranch = @($blk | Where-Object { -not $_.branch })
    if ($noBranch.Count) {
        Write-Host "  (no branch recorded) -- no branch decision applies; adjudicate each key on its own" -ForegroundColor Yellow
        foreach ($r in $noBranch) { Write-Host ("      {0,-18} {1}" -f $r.key, ($r.why -replace $whyLead, '')) }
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
