# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    PreToolUse gate: keep concurrent Claude Code sessions from BUILDING in a shared primary checkout.

.DESCRIPTION
    Installed to the USER scope (%USERPROFILE%\.claude\hooks\) by scripts\worktree\install-gate.ps1, so
    it governs every session in every worktree the moment it lands -- a project-scoped hook would live on
    one branch and reach the other worktrees only once each merged it.

    It denies at least these two things, only inside a governed primary checkout; the rules below add
    more, and hook input it cannot read or parse is denied anywhere while the gate is on (see FAILS OPEN):

      1. A Write/Edit/MultiEdit/NotebookEdit whose TARGET PATH is inside the primary checkout -- its working
         tree, AND the shared .git beside it. Those are two different things and the difference is
         load-bearing, so do not shorten this line back to "working tree": nothing under .git/ is IN the
         working tree, yet .git/hooks/ and .git/config must still deny (rules 1/1b, and a test pins it).
         The one carve-out is the cross-session coordination state at .git/mefor-coord/, where handoff
         documents and delivery receipts are allowed and the machine-read registries are not -- see rule 1b.
      2. A Task/Agent/Workflow dispatch made FROM the primary -- because a subagent inherits the parent's
         cwd, cannot create a worktree of its own, and its denied edits do not reliably surface to the
         parent (measured: the parent's result came back with an EMPTY permission_denials list). Blocking
         the fan-out costs one second; letting it run costs the whole workflow. A Task/Agent call whose
         subagent_type is exactly web-fetch or claude-code-guide is exempt; the "# Rule 2" comment block
         below says why and names at least its residuals.

    RULE 1 IS KEYED ON THE TARGET PATH, NOT ON THE SESSION'S cwd. Over 30 days, 29% of the
    Edit/Write calls made by sessions sitting in the primary wrote into a sibling worktree by absolute
    path -- i.e. already correct. A cwd-keyed write rule would have denied all 4,010 of them. That 29%
    is a share of those primary-seated sessions' own calls, NOT of every call in the repo. Other
    rules, and a relative path, do depend on the cwd: docs/WORKTREE-GATE.md, "Why it exists", states
    what the cwd decides, with the counts and the population.

    FAILS OPEN on error paths such as missing fields and an unreadable allowlist. A guardrail that
    wedges all work gets uninstalled, and then it protects nothing. HOOK INPUT THAT CANNOT BE READ OR
    DOES NOT PARSE IS ONE EXCEPTION: while the allowlist governs anything, it is DENIED in every
    session, governed or not, because the gate cannot tell whether such a call is governed (see the
    comments above the stdin read and the ConvertFrom-Json call).

    This is a guardrail against the ACCIDENTAL primary edit -- the "I forgot to spin up a worktree" case.
    It is NOT a security boundary: it inspects tool arguments, so a file written from a shell command is
    not seen. The shared .git/hooks/pre-commit is the backstop for that.

.NOTES
    Kill switch (from a plain terminal, takes effect immediately, no restart):
        pwsh -File scripts\worktree\install-gate.ps1 -Uninstall
    Deliberately NOT named in the deny message: a model running in bypassPermissions would use it.
#>
[CmdletBinding()]
param(
    # Newline-delimited list of primary checkouts to govern. Absent or empty => the gate is OFF.
    #
    # Resolved null-safely: $env:USERPROFILE is Windows-only and is NULL elsewhere, where Join-Path throws
    # a parameter-binding error instead of returning a path. In a PARAMETER DEFAULT that is evaluated
    # during binding, so it would kill the hook before its first line -- and a hook that exits
    # non-zero-but-not-2 lets the tool call through SILENTLY. The gate would be off with nothing to say so.
    # NB `$( ... )`, not `( ... )`. A bare paren opens a COMMAND-INVOCATION group, so PowerShell parses the
    # `if` as a command NAME and fails with "The term 'if' is not recognized". A statement needs a
    # subexpression. This shipped broken and was invisible to 192 tests, because every one of them passes
    # -ReposFile explicitly and a parameter default is not evaluated when a value is supplied -- so nothing
    # ever exercised the production path. The gate was OFF on every real tool call for the length of one
    # install. tests/test_worktree_gate_default_reposfile.py now runs it with NO arguments.
    [string]$ReposFile = (Join-Path $(
        if ($env:USERPROFILE) { $env:USERPROFILE } else { [Environment]::GetFolderPath('UserProfile') }
    ) ".claude/hooks/worktree-gate.repos.txt")
)

# A HUMAN LABEL, not the parity check. `install-gate.ps1 -Status` compares SHA-256 and that comparison is
# authoritative; this string exists so the output is readable, and it is bumped by hand.
#
# Which means it can lie, and immediately did: rules 1a, 3c and 3d were added without bumping it, so
# -Status printed the SAME version on both sides directly above a *** STALE *** verdict. The SHA caught
# the drift, but a stamp that disagrees with the verdict beside it is the exact ambiguity this machinery
# exists to remove. -Status now prints the SHA prefix on both lines, so agreement is visible rather than
# asserted, and this label can never again be the only thing a reader compares.
$GateVersion = "2026.11.29.1"

# THE SHELL ENTRY'S TIMEOUT, STATED ONCE (review round 56f5830e). Several notes below say the install
# gives this hook 15 s and that a killed hook lets the command through. That is NOT true of the
# Bash|PowerShell entry: scripts/worktree/install-gate.ps1 installs it with a 60 s timeout and
# onFailure = block, so a gate that runs out of time REFUSES the call. The 15 s figure is the other
# matchers' timeout. install-gate.ps1 is the source of record; read it there rather than here. The
# notes are kept as written, each marked; the cost they measure is still real, as latency and, past
# 60 s, as a refusal of a command that may be harmless.

# Fail OPEN: any unhandled error must let the tool call through, never block it.
$ErrorActionPreference = "SilentlyContinue"

function Write-Deny([string]$Reason, [string]$Rule = "?", [string]$Detail = "") {
    # Leave a RECEIPT before denying. Until this existed the gate was unfalsifiable: it wrote its decision
    # to stdout and exited 0, so nothing on the box could answer "how many drift events did we prevent",
    # "is the false-positive rate 1/day or 1/1000", or "did that fix change anything" -- and every severity
    # ranking about this machinery was therefore an opinion. Best-effort and never load-bearing: the log
    # lives beside the allowlist, and if the append fails the deny still goes out.
    #
    # Deliberately NOT logged: the raw command or file contents. Each rule passes a $Detail it composed
    # itself (a verb, a target path), so an argument carrying a secret cannot end up in a plaintext log.
    try {
        $logDir = Split-Path -Parent $ReposFile
        if ($logDir -and (Test-Path -LiteralPath $logDir)) {
            # ONE RECORD IS ONE LINE, always. $Detail is composed from tool input, so an embedded newline
            # or tab would let a crafted path forge extra records in a log whose whole purpose is counting.
            # Strip both and cap the length before composing.
            $clean = {
                param($s)
                $t = ("$s" -replace '[\r\n\t]', ' ')
                if ($t.Length -gt 400) { $t.Substring(0, 400) + '...' } else { $t }
            }
            $stamp = (Get-Date).ToString("s")
            $line = "$stamp`tv$GateVersion`tpid=$PID`trule=$(& $clean $Rule)`ttool=$(& $clean $tool)" +
                    "`tcwd=$(& $clean $cwdRaw)`t$(& $clean $Detail)"
            # Every session on the box shares this file, so concurrent denies race. Add-Content silently
            # dropped records under contention -- and a lossy counter is worse than none, because it reads
            # as a measurement. Retry a bounded number of times, then give up quietly: the deny matters,
            # the receipt does not.
            $path = Join-Path $logDir "worktree-gate.log"
            for ($i = 0; $i -lt 5; $i++) {
                try {
                    [System.IO.File]::AppendAllText($path, $line + [Environment]::NewLine)
                    break
                } catch {
                    Start-Sleep -Milliseconds (10 * ($i + 1))
                }
            }
        }
    } catch { }

    # The hookSpecificOutput WRAPPER IS MANDATORY. A bare {"permissionDecision":"deny"} is silently
    # ignored and the tool call proceeds (measured, and reported upstream as #4669 / #37210).
    #
    # EVERY reason goes through Protect-CommandLines, at the ONE place every rule already funnels
    # through, so a rule added later is covered without its author knowing this exists. See the
    # function for what it does and, more importantly, for what it does NOT do -- it is a backstop
    # under Get-SafeForCommand, never a replacement for it.
    $payload = @{
        hookSpecificOutput = @{
            hookEventName            = "PreToolUse"
            permissionDecision       = "deny"
            permissionDecisionReason = (Protect-CommandLines $Reason)
        }
    }
    # ASCII, EVERY NON-ASCII CHARACTER AS \uXXXX. [Console]::Out encodes with the console's output
    # page and Claude Code reads UTF-8: under cp932 a reason quoting U+30BD carried the bytes 83 5C, a
    # stray `\` in a JSON string, so the deny no longer parsed and decided nothing.
    [Console]::Out.Write(($payload | ConvertTo-Json -Compress -Depth 6 -EscapeHandling EscapeNonAscii))
    exit 0
}

# Canonicalize before comparing. Without GetFullPath, `...\MessageFoundry-tpA\..\MessageFoundry\x.md`
# does not string-match the primary's prefix and walks straight through the gate.
#
# SPLIT IN TWO (BACKLOG #1061) so there is exactly ONE definition of "resolve this path", with two views
# of the result. Rule 3c needs this resolution but must NOT have the lowercasing tail: it hands the result
# to `git -C`, and this file warns at the top of the rule-3b resolver and again inside rule 3d that a
# lowercased path works on Windows and silently misses the real directory on a case-sensitive filesystem.
# A second resolver written beside this one would be two definitions that drift invisibly, so the raw form
# IS the shared core and Get-ComparablePath is a fold on top of it.
#
# The non-fully-qualified base is now REJECTED explicitly rather than thrown and caught. Same answer --
# GetFullPath demands a FULLY QUALIFIED base and threw otherwise -- but stating it makes "" mean exactly
# one thing, "I could not resolve this", which rule 3c distinguishes from "git says this is not a repo".
# IsPathFullyQualified, not IsPathRooted: on Windows `IsPathRooted("/tmp")` is true while
# `GetFullPath(x, "/tmp")` still throws, and that throw is what the old catch was absorbing.
function Get-FullPathRaw([string]$Path, [string]$Base, [switch]$Lexical) {
    if (-not $Path) { return "" }
    # THE NT-NAMESPACE PREFIX (BACKLOG #5454) is mapped onto `\\?\` here, on BOTH inputs, so every rule
    # gets it -- rules 3c and 3d hand this result to `git -C`, not only to Get-ComparablePath. GetFullPath
    # keeps `\??\` verbatim but reads `/??/` (or any mixed-separator form) as ROOT-RELATIVE, so `/??/C:/x`
    # came back as `<cwd-drive>:\??\C:\x`, a path git cannot enter, while git accepts `/??/C:/x` itself
    # (rc=0, measured 2026-11-18). The base matters because rule 3c resolves git's relative `.git` against
    # the `-C` value it asked about. Windows only: on POSIX `/??/x` is an ordinary absolute path.
    #
    # NOT under the LEXICAL path form (-Lexical, or Set-PathForm below): there this function is the
    # pre-#5454 resolver byte for byte, which is what lets every rule re-run its pre-#5454 decision.
    # Read through Test-Path: a caller running these functions alone under Set-StrictMode has no such
    # variable, and a bare read would throw there (tests/test_install_gate_allowlist_merge.py does that).
    $formLexical = (Test-Path variable:script:PathFormLexical) -and $script:PathFormLexical
    if ($IsWindows -and -not ($Lexical -or $formLexical)) {
        if ($Path -match '^[\\/]\?\?[\\/]') { $Path = '\\?\' + ($Path.Substring(4) -replace '/', '\') }
        if ($Base -match '^[\\/]\?\?[\\/]') { $Base = '\\?\' + ($Base.Substring(4) -replace '/', '\') }
    }
    try {
        # A RELATIVE path must resolve against the SESSION's cwd, not this hook process's. `../../..` is
        # exactly how a session sitting in <primary>/.claude/worktrees/<x> names the repo root, and
        # GetFullPath($Path) alone resolved it against wherever pwsh happened to be started -- so
        # `cd ../../.. && git reset --hard` did not look like it touched the primary and was ALLOWED
        # (measured, along with six other spellings). Callers that already have an absolute path may omit
        # $Base.
        if ($Base -and -not [System.IO.Path]::IsPathRooted($Path)) {
            if (-not [System.IO.Path]::IsPathFullyQualified($Base)) { return "" }
            return [System.IO.Path]::GetFullPath($Path, $Base)
        }
        return [System.IO.Path]::GetFullPath($Path)
    } catch { return "" }
}

#: Host spellings that mean THIS MACHINE. An admin share through any of these reaches the local disk, so
#: `//localhost/c$/x` and `c:/x` are the same file and must compare equal. Deliberately NOT `[^/]+`: a
#: share on ANOTHER box is a different machine's C: drive, and folding it would let a remote path match a
#: local governed root -- a refusal naming a repository the write never touches, which is the BACKLOG
#: #1085 shape this file has already been fixed for once.
$script:LocalHostSpellings = @('localhost', '127.0.0.1', '::1', $env:COMPUTERNAME) |
    Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }

function Get-ComparablePath([string]$Path, [string]$Base) {
    <#
    THE COMPARISON IS LEXICAL AND THAT IS THE WHOLE DEFECT (BACKLOG #1071). ``GetFullPath`` never touches
    the filesystem, so it canonicalises the drive-letter spelling and nothing else. Two spellings of the
    SAME local path therefore compared UNEQUAL to a governed root and rule 3c allowed a disarm through
    them.

    MEASURED, with the consequence read back from the governed config rather than inferred from a verdict:

        \\?\C:\<governed>            git rc=0, the write LANDED in the governed config. UNCONDITIONAL.
        \\.\C:\<governed>            git rc=0 too (BACKLOG #5454, measured 2026-11-18). UNCONDITIONAL.
        \\localhost\C$\<governed>     git rc=128 "dubious ownership" -- blocked TODAY, and rc=0 with the
                                    write landing the moment an operator adds one safe.directory entry.

    THE ITEM FILES THE UNC SPELLING AND THAT IS THE CONDITIONAL ONE. The extended-length prefix needs no
    setup at all -- no share, no junction, no configuration -- which also answers the objection recorded
    on this rule that these spellings "need a SHELL command to set up" and are therefore out of reach.
    The device-prefix spellings below do not either.

    THE DEVICE FOLD (BACKLOG #5454) maps at least these device spellings of a drive or UNC path onto
    that path: `\\?\` and `\\.\` (and their `UNC\` forms), the NT-namespace `\??\`, and the namespace
    aliases `Global\`, `GLOBALROOT\??\`, `GLOBALROOT\Global??\` and `GLOBALROOT\DosDevices\`, one alias
    at most, behind either device prefix. Measured 2026-11-18: git exits 0 on `\\.\`, `\??\`, `/??/`,
    `\\.\Global\`, `\\.\GLOBALROOT\??\` and `\\.\GLOBALROOT\Global??\` in front of a worktree and names
    its real common dir, with no setup, as it does for `\\?\`. The question-mark forms of the aliases gave
    git rc=128 "Invalid argument"; they are folded anyway, because a writer such as Node accepts them
    (the code review of BACKLOG #5454 reported a file landing through `\\?\Global\`). The remainder is
    then run through GetFullPath WITH THE DRIVE AS ITS ROOT, which collapses `.` and `..` segments,
    trailing dots and trailing spaces. That is NOT always how git or a `\\?\` writer resolves the same
    text, measured by the review of round 1850f169: they treat the device prefix as the root, so a `..`
    can remove the drive segment and a later segment can name a drive again; a `\\?\` writer keeps
    `<name>.` apart from `<name>`; and it creates a real file named `nul` where GetFullPath maps that
    segment to the `\\.\nul` device.

    SO THE FOLD IS NEVER THE ONLY ANSWER. At least the governed-path decisions of rules 1, 1a, 1b, 2, 3,
    3b, 3c and 3d run under BOTH path forms and DENY IF EITHER DENIES (Set-PathForm, below): the LEXICAL
    form, Get-ComparablePathLexical, which is this function as it stood before BACKLOG #5454, kept
    unchanged; and this FOLDED form. A decision point added later is folded-only until it is wrapped the
    same way, and nothing checks that it was. Within those rules, a path the folded form reads wrongly in
    the allow direction, such as each case in the paragraph above, or a fold that cannot resolve, is still
    judged by the lexical form, so nothing the pre-#5454 gate denied there is allowed. The construction
    keeps the pre-#5454 false denies too, among them a `\\?\` path whose `..` climbs OUT of a governed root
    (`\\?\C:\<governed>\..\else`): it compared lexically as `c:/<governed>/../else`, matched the root,
    and still does. Rules 3c and 3d also ask git for the target's ABSOLUTE common dir (`rev-parse
    --path-format=absolute --git-common-dir`), which names the real repository for at least the device
    spellings the review measured, and deny if that is governed.

    It runs at the shared comparison point, so a rule inherits it wherever that rule reaches this
    function. A rule that refuses a token BEFORE comparing it does not: rule 3c's Test-ShellLiteralPath
    refuses a `-C` value that is quoted, holds a `?`, or starts with two separators, so a quoted
    `git -C '\\.\C:\<governed>' ...` never reaches this fold.

    WHAT IT STILL DOES NOT COVER, at least: a JUNCTION or other reparse point, because a lexical resolver
    cannot follow one; an admin share reaching this machine by a name not in the list above (an FQDN, a
    second IP); a device path that names a VOLUME rather than a drive letter (`\\.\Volume{<guid>}\`,
    `\\?\GLOBALROOT\Device\HarddiskVolume<n>\`), which keeps its prefix and compares as a path under
    `//./` or `//?/` (the review reported git accepting the volume-GUID spelling with rc=0); a device
    path whose first segment after the prefix is not a drive, such as `\\?\.\C:\<governed>` or an empty
    segment; a `..` that climbs past the drive and names a drive again, such as
    `\\?\X:\..\C:\<governed>`, or `\\.\C:\<governed>\..\..\<x>`, which Win32 itself resolves past the
    drive; CHAINED aliases such as `\\.\Global\Global\C:\`. Neither form folds those classes onto the
    governed drive path. Rule 3c denies at least `\\?\.\`, `\\?\X:\..\` and `\\.\Global\Global\` in front
    of a governed repo, unquoted, through the absolute common-dir query
    (tests/test_worktree_gate_dos_device.py), and rule 3d asks git the same query. Rules 1 and 3 ask git
    nothing about the path; rule 3b asks git and finds the primary, then RETURNS ("rule 3 owns it")
    without denying (review round 8e7d5e24 measured `git -C \\?\.\<primary> reset --hard` allowed). Also
    open: under the Bash tool, a DOUBLE-QUOTED device spelling written with escaped backslashes, which the
    gate reads as written while bash unescapes it; and the cost, unbatched: the extra git call per
    candidate in rules 3c and 3d, and rule 3b's git calls, which Invoke-GitRead caches by the rule
    its own note states.
    #>
    # Read through Test-Path, as in Get-FullPathRaw: a strict-mode caller of this function alone has no flag.
    if ((Test-Path variable:script:PathFormLexical) -and $script:PathFormLexical) {
        return (Get-ComparablePathLexical $Path $Base)
    }
    # `\??\` reaches here already mapped onto `\\?\`: Get-FullPathRaw does it, for every rule.
    $full = Get-FullPathRaw $Path $Base
    if (-not $full) { return "" }

    # GetFullPath keeps a device prefix. It returns a `\\?\` path VERBATIM, and it normalises a `\\.\`
    # path with `\\.\` (or `\\.\<device>\`) as the root, so neither comes back in drive-letter form; a
    # `..` in a `\\.\` path can climb past the drive there (measured, review round 8e7d5e24). Take
    # the remainder of a DRIVE or UNC device path and resolve it as an ordinary path. ORDER MATTERS: the
    # UNC result must exist before the admin-share fold below can see it.
    #
    # The match runs on an INVARIANT-lowercased copy with a case-SENSITIVE operator. `-match` folds case
    # by the current culture, and under tr-TR `I:` does not match `[a-z]`, so a device path on drive I:
    # kept its prefix (measured). The comparison form is lowercased anyway, so nothing is lost. `(?s)` and
    # `\z`: a segment holding a newline that a later `..` removes must still match.
    #
    # The namespace aliases `Global\`, `GLOBALROOT\??\`, `GLOBALROOT\Global??\` and
    # `GLOBALROOT\DosDevices\` name the same drive table, so they fold too. A device that is not a drive
    # or UNC path (`\\.\pipe\x`, `\\?\Volume{<guid>}\x`) keeps its prefix, so it never reads as a
    # relative path. IsPathFullyQualified keeps the resolution off a POSIX host, where `c:\x` is a
    # relative path; a POSIX GetFullPath never returns a leading `\\` anyway.
    $low = $full.ToLowerInvariant()
    $device = '(?s)^[\\/]{2}[?.][\\/](?:global[\\/]|globalroot[\\/](?:\?\?|global\?\?|dosdevices)[\\/])?(?<rest>.*)\z'
    if ($low -cmatch $device) {
        $rest = $Matches['rest']
        $local = $null
        if ($rest -cmatch '(?s)^unc(?:[\\/](?<unc>.*))?\z') { $local = '\\' + $Matches['unc'] }
        elseif ($rest -cmatch '^[a-z]:\z') { $local = $rest + '\' }
        elseif ($rest -cmatch '^[a-z]:[\\/]') { $local = $rest }
        # A remainder that does not resolve to a non-empty path KEEPS THE DEVICE FORM. `\\?\UNC` leaves
        # `\\`, which GetFullPath refuses, and keeping that remainder made the result "", the "could not
        # resolve" sentinel, where the pre-#5454 form was the non-empty `unc` (review round 1850f169).
        #
        # A remainder GetFullPath turns into a DEVICE keeps the drive spelling instead. Win32 maps a final
        # reserved name (`nul`, and on older builds `con`, `aux`, `com1` and more) to `\\.\<name>`, which
        # matches no root, while a device-prefixed writer creates a real file of that name in the
        # directory (review round 8e7d5e24 measured `\\.\<primary>\src\nul` allowed by both forms).
        if ($local -and [System.IO.Path]::IsPathFullyQualified($local)) {
            $resolved = ""
            try { $resolved = [System.IO.Path]::GetFullPath($local) } catch { $resolved = "" }
            if ($resolved -match '^[\\/]{2}[?.][\\/]') { $resolved = $local }
            if ($resolved -replace '[\\/]', '') { $full = $resolved }
        }
    }
    $cmp = ($full -replace '\\', '/').TrimEnd('/').ToLowerInvariant()
    if ($cmp -match '^//([^/]+)/([a-z])\$(?=/|$)') {
        if ($script:LocalHostSpellings -contains $Matches[1]) {
            $cmp = $Matches[2] + ':' + $cmp.Substring($Matches[0].Length)
        }
    }
    $cmp
}

# THE LEXICAL PATH FORM: Get-ComparablePath as it stood before BACKLOG #5454, kept as its own function
# and UNCHANGED, so every rule can re-run its pre-#5454 decision beside the folded one. Get-ComparablePath
# calls it under Set-PathForm's lexical form. Placed AFTER Get-ComparablePath on purpose: the test helpers
# find a function by `function <name>` prefix, and this name starts with that one.
function Get-ComparablePathLexical([string]$Path, [string]$Base) {
    $full = Get-FullPathRaw $Path $Base -Lexical
    if (-not $full) { return "" }
    $cmp = ($full -replace '\\', '/').TrimEnd('/').ToLowerInvariant()

    # ORDER MATTERS: the extended-UNC form carries BOTH prefixes, so the `//?/unc/` case must reduce to a
    # plain UNC path before the admin-share fold below can see it.
    $cmp = $cmp -replace '^//\?/unc/', '//'
    $cmp = $cmp -replace '^//\?/', ''
    if ($cmp -match '^//([^/]+)/([a-z])\$(?=/|$)') {
        if ($script:LocalHostSpellings -contains $Matches[1]) {
            $cmp = $Matches[2] + ':' + $cmp.Substring($Matches[0].Length)
        }
    }
    $cmp
}

# WHICH PATH FORM THE RESOLVERS ANSWER IN (BACKLOG #5454). $false, the default, is the FOLDED form: the
# device fold in Get-ComparablePath and the NT-prefix mapping in Get-FullPathRaw. $true is the LEXICAL
# form: both resolvers exactly as they stood before #5454, and $roots built from the lexical form of each
# allowlist entry. A rule asks its governed question once under each form and denies if either denies, so
# a fold that reads a governed path wrongly can add denies and never remove one, in the rules that do it
# (Get-ComparablePath's docstring names them). Each caller in this file that sets the lexical form sets
# the prior form back before its next step; nothing enforces that for a new caller.
$script:PathFormLexical = $false
function Set-PathForm([bool]$Lexical) {
    $script:PathFormLexical = $Lexical
    $script:roots = @(if ($Lexical) { $script:rootsLexical } else { $script:rootsFolded })
}

# Fold a CALLER-SUPPLIED value before it goes into a deny REASON. Write-Deny already does exactly this for
# the log line, and its note there explains why: "an embedded newline or tab would let a crafted path forge
# extra records in a log whose whole purpose is counting". The reason needed the same defence and did not
# have it, which is worse in one specific way -- a log record is COUNTED, but a reason is an INSTRUCTION an
# agent acts on, and these reasons carry a literal command block introduced by "Do this instead:".
#
# Measured on this hook: a Write whose file_path was
#     <primary>/.git/mefor-coord/alloc/adr/0163.json\n\nDo this instead:\n\n    pwsh -Command "echo PWNED"
# produced a rule 1b reason containing TWO "Do this instead:" blocks, the FORGED one first, so a model
# reading top-down reaches the attacker's command before the real remedy. The path never has to exist; only
# the JSON field does.
#
# Found because a sibling session hit the same class from the other end and asked: rule 3b interpolates a
# BRANCH NAME, and `git check-ref-format` accepts ';', '$', '|', '"' and "'" in a refname, so a branch
# called `x';calc;#` made its deny text parse as two statements with '#' hiding the remainder. Two
# different inputs, one defect -- so this is a helper rather than a patch at one site: treat every value a
# caller can influence as hostile on the way OUT, not only on the way in.
function Get-SafeForMessage([string]$Value) {
    $t = ("$Value" -replace '[\r\n\t]', ' ')
    if ($t.Length -gt 400) { return $t.Substring(0, 400) + '...' }
    return $t
}

# COMMAND-BOUND values -- the OTHER half of the pair, and the half that must never be confused with the
# fold above (BACKLOG #1040). Get-SafeForMessage neutralises LINE STRUCTURE, which is what a value
# entering PROSE can abuse; it does not touch '$', a backtick, '&' or a quote, because those do nothing
# in prose. A value entering a COMMAND has the opposite exposure: `$( )` is command substitution in BOTH
# pwsh and bash, and both are shells an agent runs these remediations in.
#
# QUOTING IS THE FIX, NOT FOLDING. Measured on a branch named `pwn$(hostname)`: bare, both shells execute
# the substitution; wrapped in single quotes, both yield the literal refname, so the emitted command still
# NAMES THE REAL BRANCH and still runs. Stripping the metacharacter instead would emit a command for a
# branch that does not exist, which is the unrunnable-remediation defect of #1032/#1035 arriving from the
# other side.
#
# SINGLE quotes, not double: `"$x"` expands `$( )` and a backtick in pwsh and `$( )` in bash, so the
# double-quoted spelling that looked safe at several sites here was not. Interior quotes are DOUBLED,
# which pwsh reads as one escaped quote and bash reads as two adjacent quoted spans -- different values,
# both inert, neither able to close the span early.
#
# $Prefix / $Suffix are AUTHOR-WRITTEN CONSTANTS placed INSIDE the quotes, for the shapes where the value
# is only part of one shell token (`<ref>:<path>`, `HEAD..<ref>`, `<root>\scripts\...\new.ps1`). They are
# escaped along with the value, which costs nothing for a constant and removes the need to trust that the
# caller checked. Measured, and it is why they exist rather than adjacent quoting: pwsh's argument parser
# splits `'main':README.md` into TWO arguments, so composing outside the quotes is wrong on pwsh even
# though bash concatenates it.
#
# Length is capped by the fold, so a 100KB value cannot bury the rest of the message. A truncated path
# fails loudly when run; an untruncated hostile one does not fail at all.
function Get-SafeForCommand([string]$Value, [string]$Prefix = "", [string]$Suffix = "") {
    $body = "$Prefix" + (Get-SafeForMessage $Value) + "$Suffix"
    return "'" + ($body -replace "'", "''") + "'"
}

# THE BACKSTOP, and the reason the two helpers above are not sufficient on their own. Using them is a
# CONVENTION, and the defect being closed here IS somebody adding an emission line without deciding which
# class it was in -- twice, in one file, within hours. A guarantee that depends on the next author
# remembering the convention is not a guarantee. Shape for the guarantee, names for the message: the same
# split rule 1b already makes for the coordination registries.
#
# So the reason is swept on its way OUT, per line, and only on lines that are runnable COMMAND FORMS -- an
# indented line beginning `pwsh` or `git`. On such a line every shell metacharacter OUTSIDE a single-quoted
# span is dropped. A value routed through Get-SafeForCommand sits INSIDE single quotes and is therefore
# untouched, which is the property that makes this safe to run over everything: it cannot make a correctly
# quoted line wrong, and it can only ever defang one that was not.
#
# An ODD number of quotes on such a line means it was not built by the helper (the helper doubles, so it
# always emits an even count), and an unbalanced quote swallows the remainder of the line in both shells.
# That line is stripped wholesale rather than partially, because tracking "inside" state through it would
# be tracking a state the shell itself will not agree with.
#
# NOT A SUBSTITUTE FOR QUOTING, and the ordering matters: this runs after interpolation, so it can only
# remove characters, never restore the value they belonged to. A line it changes is a line that should
# have used the helper.
# The character set is LOCAL, not a script-scope constant: this function is unit-tested by extracting its
# definition from this file and running it, which reaches no script-scope state -- a `$script:` constant
# would be $null there and the test would exercise a different function than the gate does.
function Protect-CommandLines([string]$Reason) {
    $meta = '$`;|&'
    $out = foreach ($line in ("$Reason" -split "`n")) {
        if ($line -cnotmatch '^\s{4,}(?:pwsh|git)\s') { $line; continue }
        $sb = [System.Text.StringBuilder]::new()
        $inQuote = $false
        foreach ($ch in $line.ToCharArray()) {
            if ($ch -eq "'") { $inQuote = -not $inQuote; [void]$sb.Append($ch); continue }
            if (-not $inQuote -and $meta.Contains($ch)) { continue }
            [void]$sb.Append($ch)
        }
        if ($inQuote) {
            # Unbalanced: not helper-built, and the shell would read past the end of the line.
            (-join ($line.ToCharArray() | Where-Object { -not ($meta.Contains($_) -or $_ -eq "'") }))
        }
        else { $sb.ToString() }
    }
    return ($out -join "`n")
}

# A git BRANCH name -> a legal worktree DIRECTORY component. Rule 3b hands back a REAL ref, and most of
# this repo's local branches contain a '/', which scripts\worktree\new.ps1's -Name can never carry (it is
# a PATH component: a slash there creates a NESTED directory, not the intended sibling). So the rule
# prints BOTH: -Branch gets the ref verbatim, -Name gets this slug.
#
# It lives HERE, not in scripts\worktree\, because install-gate.ps1 copies this hook OUTSIDE every
# working tree, so it can dot-source nothing from a checkout. No rule is duplicated: the gate SANITIZES,
# new.ps1 VALIDATES. Every output is inside new.ps1's accepted character class by construction, so this
# function never needs to know that pattern. new.ps1 must never sanitize, or a typo'd -Name would
# silently become a different directory -- the class this whole fix exists to remove.
#
# Total: the hash fallback covers a legal refname that reduces to nothing (all non-ASCII, or all
# separators). Deterministic, so one branch always maps to one directory name -- a re-run then fails
# loudly on the existing path rather than quietly creating a second worktree for the same branch.
function ConvertTo-WorktreeSlug([string]$Branch) {
    if (-not $Branch) { return "" }
    $s = $Branch -replace '[^A-Za-z0-9._-]', '-'
    $s = $s -replace '-{2,}', '-'
    $s = $s.Trim('-', '.')
    if ($s) { return $s }
    $h = [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Branch))
    return "wt-" + (($h[0..3] | ForEach-Object { $_.ToString('x2') }) -join "")
}

# Which working tree does a git command act on? ONE resolver, shared by rules 3 and 3b, because they used
# to have two and a real tree swap fell between them: rule 3 read only `-C` and cwd, so `cd <primary> &&
# git reset --hard` spelled relatively resolved to the session's own (ungoverned) worktree and it handed
# off to 3b -- which resolved the `cd` correctly, saw the primary, and returned with the comment "Rule 3
# owns it". Rule 3 had already declined. Both bowed out. Worse, 3b only handles checkout/switch, so for the
# other nine verbs there was no hand-off at all.
#
# Returns the RAW (original-case) path: rule 3b shells `git -C` with it, and on a case-sensitive
# filesystem a lowercased path misses the real directory and the whole rule silently fails open.
# Every path a git command could be acting on, in priority order, as RAW (original-case) strings.
#
# It returns a SET, not a winner, and the caller denies if ANY member is governed. That is the whole
# correction: `--work-tree` / `GIT_WORK_TREE` say where FILES land, they do NOT say which repository is
# mutated -- GIT_DIR still resolves from the cwd, so `git --work-tree=/tmp/x reset --hard` run in the
# primary still moves the SHARED repo's HEAD and index. Treating them as a replacement target turned a
# one-token flag into a bypass of the whole rule (measured DENY -> ALLOW). Only `-C` genuinely relocates
# both, so only `-C` replaces the cwd.
#
# $Prefix is the text BEFORE the git invocation on the same line, and a `cd` is honoured only from there.
# Reading `cd` from the whole command made the resolver order-blind: `git checkout main && cd ../elsewhere`
# resolved to `../elsewhere` and allowed a swap of the tree the git call had already acted on. A prefix
# that is ambiguous -- `popd`, `cd -`, a subshell, or more than one `cd` -- falls back to the session cwd,
# which is the DENY-side default.
# --- BACKLOG #1059: shell variable indirection -------------------------------
#
# The gate reads a tool ARGUMENT before anything runs, so a variable's value is generally a runtime
# fact no static resolver can follow. That much was already recorded as a pinned residual, and it is
# TRUE FOR COMPUTED VALUES. It is NOT true of the two spellings the residual actually pinned:
#
#     p="<governed wt>"; git worktree remove "$p"
#     p=../Primary-wt;   git worktree remove "$p"
#
# Both assign from a LITERAL, in the SAME line the gate is already holding. A segment here is a LINE
# (see Get-ScannableSegments), so the assignment is not somewhere else in the process -- it is in
# the string under the scanner's nose. The residual's justification was broader than its own test
# data, which is why two gate versions passed over this.
#
# SCOPE, AND IT IS DELIBERATELY THE STATICALLY-KNOWABLE SUBSET ONLY. Anything computed -- `$(...)`,
# a reference to another variable, an environment value, a value set on an earlier line -- returns
# $null and the caller keeps today's behaviour. This closes accidental indirection, which is what a
# GUARDRAIL is for; it does not pretend to stop a deliberate evasion, and the gate's own .SYNOPSIS
# already says it is not a security boundary.

function Get-LiteralAssignments([string]$Prefix) {
    <#
    Variable name -> literal value, for assignments in ``$Prefix`` whose value is a plain literal.

    A value carrying `$`, `%` or a backtick is NOT a literal -- it is another indirection, and
    resolving it would be guessing. Those are skipped, so the name stays unresolved and the caller
    refuses rather than substituting something it cannot stand behind.
    #>
    $map = @{}
    # POSIX `NAME=VALUE` at a command position, plus cmd's `set NAME=VALUE`. Anchored on a command
    # boundary so `--opt=x` and a bare `a=b` inside a longer token are not read as assignments.
    $pattern = '(?:^|[;&|]|\s)(?:set\s+)?(?<n>[A-Za-z_][A-Za-z0-9_]*)=(?<v>"[^"]*"|''[^'']*''|[^\s;&|]*)'
    foreach ($m in [regex]::Matches($Prefix, $pattern)) {
        $v = $m.Groups['v'].Value
        if ($v.Length -ge 2) {
            $first = $v[0]; $last = $v[$v.Length - 1]
            if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
                $v = $v.Substring(1, $v.Length - 2)
            }
        }
        # \x24 = $, \x25 = %, \x60 = backtick. Written as hex so the class cannot be broken by the
        # quoting of whatever edits this line next -- a `$` inside a PowerShell string is a live wire.
        if ($v -match '[\x24\x25\x60]') { continue }
        $map[$m.Groups['n'].Value] = $v
    }
    $map
}

# --- BACKLOG #1379 class two: the environment carried across statements and lines ----------------
#
# `Get-LiteralAssignments` above answers a DIFFERENT question and cannot be widened into this one. It
# maps a SHELL VARIABLE so a `"$p"` token can be substituted, it reads POSIX `NAME=VALUE` and cmd `set`
# only, and it is handed a PREFIX that stops at the first git token on ONE line. The question here is
# what value an ENVIRONMENT variable holds at the moment a later git invocation reads it, and in
# PowerShell the assignment that sets it is a separate STATEMENT -- frequently on a separate LINE.
#
# NO MATCHER REACHES THAT, AND THAT WAS PROVEN BY ATTEMPTING IT. A regex was written for the PowerShell
# spelling, it parsed, it emitted correctly, and three rows were still wrong; it was reverted rather
# than shipped. The reason is structural: a segment is a LINE (see Get-ScannableSegments), rule 3c's
# own repository-token window begins AFTER the separator before the owning git token, and both GIT_DIR
# patterns require whitespace or line start before the name. A PowerShell assignment lands outside all
# three, so widening any of them moves the boundary without crossing it.
#
# SO THE CHANGE IS STATE, NOT A PATTERN. Each segment now carries `Prior` -- the BLANKED text of
# everything that ran before it -- and this function folds that text plus the current segment up to the
# write into a single value. The value is then ONE MORE CANDIDATE, ranked exactly where git ranks it.
#
# READ OFF THE BLANKED SCAN, NEVER THE RAW LINE, and the carve-out at Remove-QuotedSpans is what makes
# that work: a quoted span holding ONE BARE WORD is unmasked (BACKLOG #1069), so an ordinary
# `$env:GIT_DIR="C:/x/.git"` arrives here with its value intact while an assignment sitting inside a
# commit message or an alias VALUE is gone entirely. Reading raw instead would let
# `git config alias.zz "!pwsh -c '$env:GIT_DIR=<ungoverned>/.git; git log'"` name the ungoverned repo
# and turn a live disarm of the governed one into an ALLOW -- the same hole the flag spelling already
# had and closed.
#
# MEASURED, by reading the value back out of the target repository rather than trusting a verdict.
# From an ungoverned cwd, each of these really writes into the repository GIT_DIR names:
#     $env:GIT_DIR='<gov>/.git'; git config <key> v        same line
#     ${env:GIT_DIR}="<gov>/.git" <newline> git config ..  across a line
#     Set-Item env:GIT_DIR '<gov>/.git' <newline> git ...  across a line
#     export GIT_DIR=<gov>/.git; git config <key> v        the POSIX carrying spelling
# and the CLEAR really restores the cwd: `$env:GIT_DIR='<gov>/.git'; Remove-Item env:GIT_DIR; git
# config <key> v` lands in the cwd, not in <gov>. That is why the removal spellings are modelled at
# all -- without them this function would report a value git is no longer reading, and a refusal
# naming a repository the write never touches is the BACKLOG #1085 defect over again.
#
# WHAT IT DELIBERATELY DOES NOT REACH -- read this as "AT LEAST the following", never as complete:
#   * A COMPUTED value -- `$env:GIT_DIR = Join-Path $r '.git'`, `"$root/.git"`, `%X%`, `+=`. The value
#     is a runtime fact, "" is the honest answer, and the caller keeps today's behaviour.
#   * A quoted value CONTAINING A SPACE. Remove-QuotedSpans masks a multi-word span, so it arrives here
#     as an empty pair and reads as no value. That is the residual the #1069 carve-out already records
#     for `-c 'alias.ci=commit --no-verify'`, inherited rather than introduced.
#   * `[Environment]::SetEnvironmentVariable('GIT_DIR', ...)` and any other API spelling.
#   * A value set by a PREVIOUS TOOL CALL. Each Bash/PowerShell call is its own process and the gate
#     holds one command, so there is nothing to read. No matcher closes that one either.
#   * CONTROL FLOW. The LAST textual event wins, which is what a straight-line script does; an
#     assignment inside an `if` or a loop is read as though it ran.
function Resolve-CarriedGitDir([string]$ScanPrefix) {
    <#
    The literal ``GIT_DIR`` in force at the end of ``$ScanPrefix``, or ``""`` when there is none and
    when it cannot be resolved WITHOUT GUESSING.

    ``$ScanPrefix`` is BLANKED scan text -- every statement and line that ran before the write under
    judgement, in textual order. ``""`` is a result and not a failure: it means the caller keeps the
    behaviour it had before this function existed.
    #>
    # No mention of the name at all is the overwhelmingly common case, so the ordinary path pays one
    # substring search rather than a regex.
    if ($ScanPrefix -notmatch 'GIT_DIR') { return "" }

    # A `#` COMMENT DOES NOT RUN, SO IT CANNOT SET ANYTHING. PowerShell and a POSIX shell agree that a
    # `#` at the start of a token opens one, which is what the lookbehind says; a `#` INSIDE a token
    # (`C:/repo#1/.git`) is an ordinary character in both and is left alone.
    #
    # THIS IS THE ONLY PLACE THE GATE MODELS COMMENTS, and it is safe HERE for a reason that does not
    # generalise to the rest of the file: everything this resolver does is new, so removing text from
    # its input can only withhold a denial that did not exist before. It can never reopen one that did.
    #
    # Without it a session that merely NOTES the variable in a comment and then configures an
    # unrelated repository gets refused, and the refusal names a repository the write never touches --
    # the BACKLOG #1085 shape, which is exactly what teaches people to route around a gate.
    $ScanPrefix = [regex]::Replace($ScanPrefix, '(?m)(?<=^|\s)#.*$', '')

    # A VALUE AS IT SURVIVES BLANKING: a bare token. It stops at whitespace, at a statement separator,
    # and at a closing brace or paren so `& { $env:GIT_DIR=x }` does not swallow the brace.
    $val = '(?<v>[^\s;&|)}]*)'
    # \x24 = $. Written as hex for the same reason Get-LiteralAssignments gives: a `$` inside a
    # PowerShell string is a live wire and the next edit to this line must not be able to arm it.
    $psName = "\x24\{?env:GIT_DIR\}?"
    $drive = 'env:\\?GIT_DIR'
    $sep = '(?:^|[\s;&|(){}])'
    # ORDERED ALTERNATION, SCANNED FOR EVERY MATCH, LAST ONE WINS -- because that is what the shell
    # does. A removal alternative captures no value, so its match clears.
    $events = @(
        "(?:$psName\s*\+?=\s*$val)"
        "(?:$sep(?:set-item|si|new-item|ni)\s+(?:-\w+\s+)*$drive\s*(?:(?:-\w+\s+)*$val)?)"
        "(?:$sep(?:remove-item|ri|rm|del|clear-item|cli)\s+(?:-\w+\s+)*$drive)"
        "(?:${sep}export\s+GIT_DIR\s*=\s*$val)"
        "(?:${sep}unset\s+(?:-v\s+)?GIT_DIR)"
    ) -join '|'
    # IGNORECASE IS REQUIRED. PowerShell writes `$Env:GIT_DIR` and `Set-Item` in mixed case by
    # convention, and [regex]::Matches is case-SENSITIVE by default -- so omitting it would silently
    # match the lowercase spellings alone, which is the failure mode this file has hit twice before.
    $hits = @([regex]::Matches($ScanPrefix, $events,
                               [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
    if ($hits.Count -eq 0) { return "" }

    $last = $hits[$hits.Count - 1]
    # `+=` APPENDS TO A VALUE THIS FUNCTION MAY NEVER HAVE SEEN, so the result is computed even when
    # the right-hand side is a literal. Checked on the whole match rather than on the value.
    if ($last.Value -match '\+=') { return "" }
    # A masked multi-word span arrives as a bare quote pair; trimming it leaves nothing, which is the
    # same answer as "no value" and clears.
    $v = $last.Groups['v'].Value.Trim('"', "'")
    if (-not $v) { return "" }
    # \x24 = $, \x25 = %, \x60 = backtick. Same class, same reason, as Get-LiteralAssignments.
    #
    # DEFENCE IN DEPTH, NOT A LOAD-BEARING GUARD, and the difference is measured rather than assumed:
    # deleting this line leaves the whole corpus green. Without it the unresolved literal (`$root/.git`)
    # becomes a candidate, git is asked about it, no such directory exists, and the candidate chain
    # falls through to the same answer. It is kept because "" is the HONEST answer -- a half-resolved
    # value looks decided -- and because a literal that happens to name a real directory would
    # otherwise decide on text the shell never meant literally. Do not read its presence as the reason
    # any current ALLOW is an ALLOW.
    if ($v -match '[\x24\x25\x60]') { return "" }
    $v
}

function Resolve-ShellIndirection([string]$Token, [string]$Prefix) {
    <#
    ``$Token`` with every variable reference replaced by a literal assigned in ``$Prefix``, or
    ``$null`` when it cannot be resolved WITHOUT GUESSING.

    $null is the honest answer, not a failure: it means the value is a runtime fact. The caller
    decides what to do with that, and today it keeps existing behaviour so this change can only
    convert an ALLOW the gate could already have decided -- never alter one it could not.
    #>
    # \x24 = $, \x25 = %. No sigil at all is the overwhelmingly common case: return unchanged so the
    # ordinary path pays nothing.
    if ($Token -notmatch '[\x24\x25]') { return $Token }

    $refPattern = '\$\{(?<n>[A-Za-z_][A-Za-z0-9_]*)\}|\$(?<n>[A-Za-z_][A-Za-z0-9_]*)|%(?<n>[A-Za-z_][A-Za-z0-9_]*)%'
    $refs = [regex]::Matches($Token, $refPattern)
    # A sigil we do NOT model -- `$(...)`, `$1`, a bare `$` -- is unresolvable by construction.
    if ($refs.Count -eq 0) { return $null }

    $map = Get-LiteralAssignments $Prefix
    foreach ($r in $refs) {
        if (-not $map.ContainsKey($r.Groups['n'].Value)) { return $null }
    }
    $out = $Token
    foreach ($r in $refs) { $out = $out.Replace($r.Value, $map[$r.Groups['n'].Value]) }
    # A sigil surviving substitution means a literal itself contained one, so the result is still
    # partly unresolved. Half-resolved is worse than unresolved: it looks decided.
    if ($out -match '[\x24\x25]') { return $null }
    $out
}

# ONE DEFINITION OF "FOLLOW A CHDIR", AND IT IS EXTRACTED RATHER THAN COPIED (BACKLOG #1065).
#
# This body used to live inline in Get-GitTargetCandidatesRaw and had exactly one caller. Rule 3c now
# needs the same answer for a DIFFERENT span of the same command line -- the region between the first
# git token and the disarm, which the resolver's own $Prefix is sliced short of and can never see. A
# second copy beside the first is how the two drift apart silently, and this file already records that
# happening: #1229's third round was a measured fail-open caused by two places spelling one fact
# differently, and the resolver's own residual list says the fix for a resolution defect belongs in the
# shared helper "rather than to this rule".
#
# RETURNS "" FOR EVERY CASE IT CANNOT ANSWER, and the callers treat "" and $null alike because both are
# falsy in PowerShell -- so the resolver's behaviour is byte-identical to the inline version it replaces.
# The four unanswerable cases are unchanged and are all "this text cannot be composed":
#   * `popd` or `cd -`  -- restores a directory this scan never saw;
#   * a `(` or `{`      -- a subshell whose chdir does not affect the parent;
#   * more than one     -- the fold is not a single token and this is not a shell;
#   * a target that is blank after trimming. Answering "" there costs an unclosed shape and never a
#     wrong one; inventing a target from the residue would be the second kind.
#
# WHAT QUOTING DOES TO A CALLER READING THE SCAN STRING, MEASURED RATHER THAN ASSUMED -- because the
# obvious guess is wrong in one direction and right in the other. Remove-QuotedSpans UNMASKS a quoted
# span holding one bare word, so `cd "."`, `cd '.'` and a quoted path with no space are all followed
# exactly like the unquoted spelling. It blanks a span containing whitespace to an empty pair, so a
# QUOTED target CONTAINING A SPACE (`cd "C:/Pri mary"`) is not followed at all -- and that is a stated
# residual, not a hazard: the pair defeats the regex, nothing is returned, and the caller keeps the
# behaviour it had. The UNQUOTED spacey spelling IS followed, because the capture class here admits
# spaces and stops at the separator -- unlike the `-C` reader's `[^"\s]+`, which is a different
# residual this file already records. A caller reading RAW text is unaffected by any of it.

# THE CHDIR VERBS, AT COMMAND POSITION ONLY (review of BACKLOG #5643). The own-window guard asked
# whether the prefix held a chdir verb ANYWHERE, so `echo cd` read as an unfollowable chdir and
# switched rule 3d's added reading off. Same verb list as rule 3c's $chdirVerbs; the position is the line
# start, a separator, or a group opener.
function Get-ChdirAtCommandPattern {
    '(?:^|[;&|(){}])\s*(?:cd|chdir|pushd|popd|sl|set-location|push-location|pop-location)(?=[\s;&|(){}]|$)'
}

function Get-ChdirTargetRaw([string]$Text) {
    if (-not $Text) { return "" }
    if ($Text -match '(?:^|\s)(?:popd|cd\s+-(?:\s|$))') { return "" }
    if ($Text -match '[({]') { return "" }
    # THE VERB LIST AND THE IGNORECASE OPTION ARE BOTH LOAD-BEARING and are carried over verbatim.
    # [regex]::Matches is case-SENSITIVE by default and PowerShell verbs are conventionally written
    # `Set-Location`, so a case-sensitive alternation of lowercase spellings would match none of them
    # and this helper would silently do nothing. The shells being matched are themselves
    # case-insensitive, so this widens nothing that was not already reachable.
    $chdirComposeVerbs = 'cd|chdir|pushd|sl|set-location|push-location'
    $cds = [regex]::Matches(
        $Text,
        "(?:^|\s)(?:$chdirComposeVerbs)\s+`"?([^`"&|;]+?)`"?\s*(?:&&|;|\||`$)",
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($cds.Count -ne 1) { return "" }
    $cds[0].Groups[1].Value.Trim()
}

# git's global `-C <path>`, as the resolver and rule 3c's window fold both spell it. One spelling of the
# pattern, not one reading: the resolver applies it to the RAW line and the fold to the blanked SCAN
# window, so `-C "a b"` reads as `a` to the first and as nothing to the second.
function Get-GitDashCPattern { '(?:^|\s)-C\s+"?([^"\s]+)"?' }

# A bare `-C` FLAG, value or not: the count a reader compares its readable values against, and the
# presence test rules 3 and 3c ask of a window. One spelling, beside the value pattern above.
function Get-GitDashCPresencePattern { '(?:^|\s)-C\s' }

# git applies repeated `-C` cumulatively: each relative one is rooted in the directory the previous one
# named. The resolver's $postC and rule 3c's window fold both walk that fold, so it is written once.
function Get-DashCFold([string]$Base, [string[]]$DashCs) {
    $at = $Base
    foreach ($dashC in $DashCs) {
        $at = $(if ($at -and -not [System.IO.Path]::IsPathRooted($dashC)) { Join-Path $at $dashC } else { $dashC })
    }
    $at
}

# RULE 3c's WINDOW FOLD, AND WHY IT IS CONSULTED FOR A DENY ONLY (BACKLOG #1446)
#
# THE DEFECT. When the disarming invocation carries its own RELATIVE `-C`, git roots it in the directory
# a chdir earlier on the line moved the shell to. The resolver's prefix is sliced at the first git token,
# so it cannot see that chdir and rooted the `-C` at the session cwd. From an ungoverned clone,
#     git status && cd <primary> && git -C . config core.hooksPath /nope
# therefore ALLOWED while writing the governed shared config.
#
# THE FOLD NEVER DECIDES AN ALLOW. The first build of this fix put the fold FIRST in the candidate
# chain, so it could also turn a DENY into an ALLOW, and adversarial review measured that direction
# failing open again and again. Each shape below DENIED on the pre-fix gate, ALLOWED on a build that
# let the fold decide, and wrote the governed config for real:
#     a second chdir the scan cannot read     eval 'cd <p>', \cd <p>, iex 'cd ..; cd x', cd.., cd\,
#                                             a module-qualified Set-Location, a function running cd ..
#     a wrapper that moves git                env -C <p> git ..., env --chdir=<p> git ...
#     a write the fold does not describe      config --file <p>/.git/config, GIT_CONFIG, a disarm
#                                             nested in $(...), a -C after a -c disarm
#     a chdir or git that is not the builtin  a function or alias defined earlier in the command
#     a path the gate reads differently       a quote pair or a bash backslash inside the target,
#                                             a junction to the primary
# That is at least what was measured, not a complete list (CLAUDE.md section 11). The text of a command
# does not tell the hook where git stands, so an ALLOW decided on that text is decided on a guess. So
# rule 3c walks the pre-fix chain first, unchanged, and asks git about the fold only when that chain
# found nothing governed; the fold then decides only if git answers GOVERNED on it.
#
# ITS VERDICT CAN ONLY ADD A DENY, BUT IT IS ONE MORE GIT CALL, and that is not free. A killed hook lets
# the command through, and the install sets a 15 s timeout (NOT for the shell entry: see THE SHELL
# ENTRY'S TIMEOUT near the top). Measured on review: with the fold asked
# FIRST, a target naming an unreachable UNC host stalled `git rev-parse` for about 42 s, past that
# timeout, and turned a pre-fix DENY into an ALLOW. Asking it LAST means a stall can no longer delay
# this segment's own DENY, and Test-ShellLiteralPath refuses a UNC target. A later segment's DENY can
# still be pre-empted by a stall here, and a mapped network drive is not recognised as remote; the
# pre-fix gate has the same exposure through any `-C` it asks git about.
#
# WHAT IT GIVES UP, stated so no stronger claim is read in. The mirror case -- a chdir AWAY from the
# governed repo, `cd <ungoverned> && git -C . config <key> v` run from the primary -- still DENIES and
# still names the primary, exactly as before #1446. Its rows are strict xfails.
#
# THE CHECKS BELOW NARROW FALSE DENIES, not holes. They keep the fold for the shape where git runs in
# the chdir: the chdir is entered from `&&` or `;`; its target is ONE token followed by `&&` or `;` and
# then directly by the owning git token; nothing stands in front of that git token; and the
# invocation's own flag window holds no separator. AT LEAST these also decline: a second chdir-verb
# token anywhere in the window; a target the shell would rewrite (Test-ShellLiteralPath); and a
# drive-relative or Git Bash `/c/...` target, both rooted against a directory the hook cannot see.
function Test-ShellLiteralPath([string]$Token) {
    # A value the shell would rewrite before the command sees it: a quote, `~`, `$`, `%`, a backtick,
    # a wildcard, a redirect, or a leading `-` or `+` that reads as an option. And a UNC path, which
    # can stall git for longer than the hook may run. ONE list for both halves of the fold.
    if (-not $Token) { return $false }
    if ($Token -match "['`"~\x24\x25\x60*?\[\]<>]") { return $false }
    if ($Token -match '(?:^|[\\/\s])[-+]') { return $false }
    if ($Token -match '^[\\/]{2}') { return $false }
    if ([System.IO.Path]::IsPathRooted($Token) -and
        -not [System.IO.Path]::IsPathFullyQualified($Token)) { return $false }
    $true
}

function Test-WindowChdirUsable([string]$Followed, [string]$ChdirWin, [string]$ChdirToOwn,
                                [string]$OwnLead, [string]$OwnWin, [string]$ChdirVerbs) {
    if (-not (Test-ShellLiteralPath $Followed)) { return $false }
    if ($OwnWin -match '[;&|(){}]') { return $false }
    if ($OwnLead -match '\S') { return $false }
    $verbTokens = [regex]::Matches($ChdirWin, "(?:^|[\s;&|(){}])(?<verb>$ChdirVerbs)(?=\s|$)",
                                   [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($verbTokens.Count -ne 1) { return $false }
    $sep = "(?:(?<![&|])&&|(?<![;&|]);)"
    $ChdirToOwn -match "$sep\s*(?:$ChdirVerbs)\s+[^\s;&|(){}<>]+\s*$sep\s*$"
}

# THE FOLD ITSELF: the invocation's own `-C` tokens, read off its flag window, applied in order over the
# followed chdir, so `cd <u> && git -C . -C ../Primary config ...` stands in the primary. Returns ""
# rather than guessing when the window holds no `-C` the pattern can read, or one Test-ShellLiteralPath
# refuses.
function Get-WindowFoldRaw([string]$WindowChdir, [string]$WindowScan) {
    $windowCs = @([regex]::Matches($WindowScan, (Get-GitDashCPattern)) | ForEach-Object { $_.Groups[1].Value })
    if ($windowCs.Count -eq 0) { return "" }
    if ($windowCs.Count -ne [regex]::Matches($WindowScan, (Get-GitDashCPresencePattern)).Count) { return "" }
    foreach ($wc in $windowCs) { if (-not (Test-ShellLiteralPath $wc)) { return "" } }
    Get-DashCFold $WindowChdir $windowCs
}

# THE OWNING INVOCATION OF A MATCH ON THE SCAN STRING, written once (BACKLOG #5643). Rule 3c worked
# this out inline, and rule 3's repository-token check carried a second copy of the same lines. Rule 3d
# now needs it too, so it is one function rather than three copies.
#
# GIVEN an index $At into $Scan, it returns the git token that owns it -- the LAST one at or before
# $At -- and the window from the separator before that token up to $At, which holds that
# invocation's own flags and any environment assignment written in front of it. Everything is an index
# into SCAN; nothing here crosses into Raw (see Get-ScanRawIndexMap for the one place that does).
#
# -SeparatorInToken is opt-in and default-off, so rule 3c's window is byte-identical to its inline
# original. $gitInvocation's match can START on the separator itself (`a;git x` matches from the `;`),
# and the inline original then searched for a separator only BEFORE that one, so the window ran back
# over the previous command. Rule 3d passes the switch, which starts the window just after it.
function Get-OwnInvocationWindow([string]$Scan, [int]$At, [switch]$SeparatorInToken, [switch]$IgnoreCase) {
    # -IgnoreCase, default off: rule 3d's Windows reading, where `Git` and `GIT` run git.exe too.
    $gitTokens = @(if ($IgnoreCase) {
            [regex]::Matches($Scan, $gitInvocation, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        } else { [regex]::Matches($Scan, $gitInvocation) })
    $own = $null
    foreach ($g in $gitTokens) { if ($g.Index -le $At) { $own = $g } else { break } }
    $start = 0
    if ($own) {
        $sepBefore = [regex]::Matches($Scan.Substring(0, $own.Index), '[;&|(){}]')
        if ($sepBefore.Count -gt 0) {
            $last = $sepBefore[$sepBefore.Count - 1]
            $start = $last.Index + $last.Length
        }
        if ($SeparatorInToken -and $own.Length -gt 0 -and ';&|(`{'.Contains([string]$own.Value[0])) {
            $start = $own.Index + 1
        }
    }
    if ($start -gt $At) { $start = $At }
    [pscustomobject]@{
        GitTokens = $gitTokens
        Own       = $own
        Start     = $start
        CmdWin    = $Scan.Substring($start, $At - $start)
    }
}

# SCAN INDEX -> RAW INDEX for one segment (BACKLOG #5643). Remove-QuotedSpans does not preserve length,
# so an offset found on the scan string cannot be used on the raw line as it stands. This re-runs the
# same scan with its -Map on, and returns the raw index of every scan character -- one more entry,
# Raw.Length, stands for the end of the string.
#
# IT CHECKS ITS OWN ANSWER: if the re-run does not reproduce the segment's Scan exactly, or the
# segment carries no convention, it returns $null and the caller keeps its pre-change reading. A map
# that is wrong would slice the raw line at the wrong place, which is the defect this exists to close.
function Get-ScanRawIndexMap($Seg) {
    if ($null -eq $Seg -or $null -eq $Seg.Conv) { return $null }
    $map = [System.Collections.Generic.List[int]]::new()
    $again = Remove-QuotedSpans ([string]$Seg.Raw) ([string]$Seg.Conv) $map
    if ($again -cne [string]$Seg.Scan -or $map.Count -ne $again.Length) { return $null }
    $map.Add(([string]$Seg.Raw).Length)
    , $map.ToArray()
}

# ===================================================================================================
# THE ADDED READINGS OF RULES 3, 3b AND 3c: ONE INVOCATION AT A TIME, OFF THE SCAN (BACKLOG #5642, #5655)
#
# TWO MEASURED FAIL-OPENS, ONE CAUSE: the shared readers read the RAW line.
#   #5642  Their patterns strip DOUBLE quotes only, so `git -C '<primary>' reset --hard`, the same with
#          --work-tree, GIT_WORK_TREE, --git-dir or GIT_DIR, and `cd '<worktree>' && git checkout <b>`
#          resolved to a path with quote characters in it, which names nothing, and were ALLOWED.
#   #5655  Rule 3 took the line's FIRST `-C` as every invocation's target, so an earlier command's
#          `-C`, or a `-C` inside a quoted argument, suppressed the inferred cwd target of a later
#          `git reset --hard`; and rule 3b judged only the first verb-bearing invocation.
#
# THE READER IS THE SCAN, which is the gate's existing tokenizer: Remove-QuotedSpans unquotes a quoted
# span holding one bare word, single or double and under either host's escape, joins quoted pieces
# (`'a'/'b'` reads `a/b`), and blanks a span with whitespace in it, so a quoted commit message or echo
# cannot supply a token. It does not unquote every form the shell accepts: at least `-C ''<p>`,
# `-C <p>''` and `-C $'<p>'` are not read as bash reads them (measured ALLOW at f0e49f45c5c too).
# Those three are refused through Get-AddedCommandReadings' joined reading (BACKLOG #5655 step 7),
# which spells such a word as the shell passes it; Read-ShellWords says what that walk does not read.
# Each invocation is read from its OWN window -- from the
# separator before its owning git token up to its verb -- through the resolver's -OwnWindow branch,
# which folds that invocation's own `-C` tokens over a chdir it can follow and answers NOTHING where it
# cannot. The window is also handed in as the resolver's $Line, so --work-tree, GIT_WORK_TREE,
# --git-dir and GIT_DIR are read off the same unquoted window.
#
# ADDED, NEVER SUBSTITUTED, AND THAT IS WHAT MAKES THE CHANGE STRICTLY TIGHTER. Every reading the gate
# made before still runs first and unchanged. These readings run only where it found nothing, and each
# can only add a DENY. A previous attempt replaced the raw readers with quote-stripping ones and moved
# verdicts toward ALLOW: a correctly unquoted `-C` then suppressed the inferred cwd target exactly as
# #5655 describes. The cost of adding is that every false deny the old readings make is kept, and
# that a misreading here is a NEW false deny: review rounds measured three (a `-C` after a `-c`
# disarm, a chdir on an earlier line, a grep's `-c` after a config read), each fixed with a control
# row, and others are not ruled out.
#
# THE VERB HUNT HAS NO COMMAND-POSITION TEST, DELIBERATELY. It never had one (`echo git reset --hard`
# from the primary denies), and a reading that skipped wrapper words such as `time git` or `command
# git` would leave exactly the #5655 shape open behind them. A git word in prose costs a false deny in
# the direction the old reading already errs. The owning-word search, Get-GitWordBefore, does test
# position; rules 3 and 3c read its window BESIDE the broader one, never instead of it.
#
# WHAT IT DOES NOT READ, AT LEAST: a quoted path with whitespace in it (blanked by the scan, so the
# window answers nothing and the old reading decides); a `-C` value the shell would still expand
# (Test-ShellLiteralPath); a chdir the resolver cannot follow (popd, a chdir in parentheses, two
# chdirs, a relative chdir after an earlier line's) where the invocation's `-C` does not make that
# directory irrelevant -- an absolute `-C` is read past such a chdir, under the conditions in
# Get-InvocationReading and the resolver's -OwnWindow branch; and git options after the verb.
# Rules 3 and 3c do not reliably read a git word that rules 3 and 3c's case-sensitive match of
# `$gitInvocation` misses, such as `GIT` (an unquoted `.exe` suffix is read in any case since BACKLOG
# #5655 step 3; a quoted program path ending `git.EXE` is still not, Remove-QuotedSpans says why).
# On Windows and macOS, Get-AddedCommandReadings spells `GIT` as `git` where it follows the line start,
# a separator, an opener, `$(` or a backtick, with only blanks and plain `NAME=value` assignments
# between, and the walk reads it as code; its note says what that excludes. So `GIT reset --hard`
# and `GIT config core.hooksPath /nope` from the primary, ALLOWED under the PowerShell tool on
# Windows on 2026-11-18, are refused, and `if true; then GIT reset --hard; fi` is not rewritten,
# nor is a `GIT` after `do`, `!`, `time`, `env` or `exec`. Under the PowerShell tool, at least
# these are not rewritten and are ALLOWED from the primary, as on origin/main: a `GIT` after a
# backtick, which is the escape character there, or after the dot-source `.` (Lander hold of
# 2026-11-23), and after an assignment or `return` (`$x = GIT reset --hard`, `return GIT reset
# --hard`, review round a9c38332ff). On Linux it is not rewritten (a macOS volume formatted case-sensitive
# gets the rewrite all the same, which costs only a false deny). Also, at least: any line after an
# earlier line whose chdir sits in parentheses, which makes the earlier-line reading answer
# nothing, unless the invocation's `-C` fold ends absolute and its window names no work tree or git
# dir. Under Bash `(cd x && ls)` is a subshell and the shell does not move; under the PowerShell
# tool `(Set-Location <p>)` DOES move the shell, so `(Set-Location <p>)` then `git -C . reset
# --hard` is allowed (fail-open, f0e49f45c5c has it too).
# And after such a line, a `-C` window that also names a work tree or git dir is not read: git roots a
# relative `--git-dir` or `--work-tree` against the `-C` directory, not against the unknown one, but
# the $absC test excludes every such window, so `git -C '<p>' --work-tree=<rel> reset --hard` and
# `git -C '<p>' --git-dir=<rel> config <key>` are allowed there (fail-open, f0e49f45c5c has it too).
# Also: a chdir ahead of an invocation joined by a bracket (`cd <p> && git -C <o> log $(git reset
# --hard)`) where Get-InvocationReading's bracket reading reads nothing. Get-AddedCommandReadings'
# hoisted reading refuses the measured examples of this, at least two chdirs (`cd <p> && cd sub &&
# git -C <o> log $(git reset --hard)`) and a closed bracket between the chdir and the open one (`cd
# <p>`, then `echo $(date); git -C <o> log $(git reset --hard)`), each ALLOWED on 2026-11-18; it reads
# only a one-line `$( )` or backtick span with no bracket inside, so a nested one is still read only
# here. Still allowed, at least: a `-C` re-quoted inside a `bash -c` payload with `'\''` or `'"'"'`,
# because the payload's extraction stops at the first joint, as it did at f0e49f45c5c (the joined
# reading leaves a payload holding a blank as given; Get-JoinedWordsReading says why); and A GIT BASH
# DRIVE SPELLING, `/c/<primary>`, which no reading maps to the primary, so `git -C /c/<primary> reset
# --hard` is allowed (fail-open, f0e49f45c5c has it too).
# THESE WERE ALLOWED FROM OUTSIDE ON 2026-11-18 AND ARE REFUSED BY GET-ADDEDCOMMANDREADINGS' REWRITES
# (BACKLOG #5655 step 3), named so a reader of the old list does not take them as open: a `config`
# disarm whose first `config` word sits in a closed `$( )` (`git -C '<p>' -c user.name=$(git config
# user.name) config <key>`); a repository token in the owning window behind such a `-c`
# (`git --git-dir='<p>/.git' -c user.name=$( git log -1) config <key>`, and the same behind
# `GIT_DIR='<p>/.git'`); and a path-qualified or escaped outer git (`/usr/bin/git -C '<p>' -c
# user.name=$(git log -1) config <key>`, the same with `\git`). Rule 3c's own readings still miss each
# of them; the rewrites hand the rules a spelling they read.
#
# KNOWN FALSE DENIES OF THESE READINGS, left open, at least these. Each one with an example command
# here is pinned as a DENY row in tests/test_worktree_gate_quoted_and_every_invocation.py,
# test_known_false_denies_of_the_added_readings_still_deny:
#   * a later disarm judged by rule 3c's first chain can take an earlier command's `-C`;
#   * an earlier bracket-joined command's `-C` or `--git-dir` can decide (`if (git -C <p> diff
#     --quiet) { git reset --hard }` from outside);
#   * rule 3c's later-disarm filter counts `.git` as a git word (`git config core.hooksPath ; grep
#     --exclude-dir=.git -c alias.lg f` from the primary);
#   * a chdir in an earlier line's heredoc, here-string or multi-line `bash -c` body is read as a
#     real one, by the prior-lines reading and by the bracket reading alike (a heredoc body holding
#     `cd <p>`, then `echo hi; git -C <o> log $(git reset --hard)`, from outside under Bash);
#   * a `config` pathspec after a closed `$( )` reads as a config disarm (`git -C '<p>' log $(git
#     rev-parse HEAD) -- config <key> x` from outside);
#   * rule 3c's first window can start at a git word inside a closed `$( )`, or at the git of a
#     `.git` path, and then names no `-C`, so that reading falls back to the session cwd (`git -C <o>
#     -c user.name=$(git log -1 --format=%an) config <key>` and `git -C <o> --git-dir=$(echo .git)
#     config <key>` from the primary; origin/main's too);
#   * the $absC fold reads a `-C` inside a closed `$( )` as the outer invocation's, after an earlier
#     line's chdir in parentheses (`(cd <tmp> && ls)`, then `git -c a=$(git -C '<p>' log -1) config
#     <key>` from outside);
#   * rule 3c's owning-word reading compares bracket COUNTS, not nesting, so an owner git in an
#     earlier closed `$( )` decides a disarm in a later one (`echo $(git -C '<p>' log -1)
#     $(/usr/bin/git config <key>)` from outside);
#   * the $absC fallback carries at least the one-line false denies of an absolute `-C` window
#     (origin/main's too) past an earlier line's chdir in parentheses. Examples origin/main
#     f0e49f45c5c allows: `(cd <tmp> && ls)`, then any of `git -C '<p>' stash list` (rule 3
#     counts `stash` whatever the subcommand), `git -C '<p>' ''--git-dir=<o>/.git config <key>` or
#     `git -C '<o>' log $(git -C '<p>' rev-parse HEAD) -- config <key> x`, from outside. A fix for
#     each belongs in the one-line reading, not in $absC.
#
# KNOWN WRONG REFUSAL TEXT, left open, origin/main's too: rule 3c words its refusal from the disarm
# match, not from what the command does, so it can call a refused read "changing" or "setting" (`git
# config --get core.hooksPath x y` and `git config --get core.hooksPath "a b"` from the primary).
#
# THE READINGS OF ONE INVOCATION, none to two (review round 3411eb8641; the bracket reading below). $At is the verb (or disarm)
# index on the scan. Where $GitAt is given -- the index the caller's own git match starts at -- the
# window runs from the last separator before THAT git word, not from the last $gitInvocation token: a
# `GIT` the case-sensitive token misses would otherwise reach back over `;` into an earlier
# command's `-C`. Without it the shared owning-token window is used, as rule 3c's chain uses it.
#
# A SECOND READING STANDS IN THE PRIOR LINES' DIRECTORY. A segment is a line, so a chdir on an earlier
# line (`cd <primary>`, then `git -C <o> status ; git reset --hard`) is not in its prefix, and a decoy
# `-C` switches off rule 3's text fallback. Where the text that ran before ($Prior) holds a chdir at
# command position, a second reading prefixes it, each line ending as a separator. Both are judged,
# since each can only add a deny.
#
# REVISED IN REVIEW ROUND b62475f26d. Besides the bracket reading, it returns ONE reading or none,
# never both: standing in the
# session cwd after an earlier line moved the shell refused a later command for a tree it never
# touches. The earlier lines are read one at a time, because the chdir follower bails on any paren or
# brace and on a second chdir anywhere in its text, so joining every earlier line switched the reading
# off for an unrelated `echo $(date)`. Only the LAST earlier line with a chdir at command position is
# used: an absolute target stands alone, and a relative one only where no earlier line moved the shell
# before it. A chdir on this line's own prefix wins where it is absolute; a relative one after an
# earlier line's chdir is unknown, so no prefixed reading is returned. Where the directory is unknown
# in any of these ways, the plain reading is still returned if the invocation's `-C` fold ends
# absolute and its window names no work tree or git dir (the $absC test below).
function Get-InvocationReading([string]$Scan, [int]$At, [int]$GitAt = -1, [string]$Prior = "") {
    if ($GitAt -ge 0) {
        $seps = [regex]::Matches($Scan.Substring(0, $GitAt), '[;&|(){}]')
        $start = $(if ($seps.Count -gt 0) { $seps[$seps.Count - 1].Index + 1 } else { 0 })
    } else {
        # Cut at the window START, not at the owning token: with -SeparatorInToken that token can begin
        # on the separator itself, and `cd <p>&&git` then left a prefix ending `cd <p>&`, which the
        # chdir follower cannot read.
        $start = (Get-OwnInvocationWindow $Scan $At -SeparatorInToken).Start
    }
    $pfx = $Scan.Substring(0, $start)
    $win = $Scan.Substring($start, $At - $start)
    $chdirAt = Get-ChdirAtCommandPattern
    $priorChdirs = @(($Prior -split '\r?\n') | Where-Object { $_ -match $chdirAt })
    # A CHDIR AHEAD OF A BRACKET-JOINED INVOCATION (BACKLOG #5655 step 3). In `cd <p> && git -C <o> log
    # $(git reset --hard)` the inner git runs in <p>, but its prefix holds the `$(`, and the chdir
    # follower reads nothing past a bracket. So one more reading stands in the prefix cut at the last
    # true separator before the innermost bracket still open here, where that cut holds a chdir the
    # follower can read and nothing between the bracket and this invocation moves the shell. Its target
    # must be absolute where an earlier line moved the shell. It is emitted beside the others, and every
    # caller uses a reading only to add a deny.
    $openAt = -1
    $depth = 0
    for ($i = $pfx.Length - 1; $i -ge 0; $i--) {
        $c = $pfx[$i]
        if ($c -eq ')' -or $c -eq '}') { $depth++ }
        elseif ($c -eq '(' -or $c -eq '{') { if ($depth -eq 0) { $openAt = $i; break }; $depth-- }
    }
    if ($openAt -ge 0 -and $pfx.Substring($openAt) -notmatch $chdirAt) {
        $outerSeps = [regex]::Matches($pfx.Substring(0, $openAt), '(?:;|\|\|?|&&|(?<![<>&])&(?![>&]))')
        # No separator ahead of the bracket on this line: the shell stands where the earlier lines left
        # it, so the last earlier line's chdir is read, under the prior-lines reading's own conditions.
        if ($outerSeps.Count -eq 0 -and $priorChdirs.Count -gt 0 -and $pfx.Substring(0, $openAt) -notmatch $chdirAt) {
            $lastCd = $priorChdirs[$priorChdirs.Count - 1]
            $lastCdTarget = Get-ChdirTargetRaw $lastCd
            if ($lastCdTarget -and ([System.IO.Path]::IsPathRooted($lastCdTarget) -or $priorChdirs.Count -eq 1)) {
                [pscustomobject]@{ ScanPrefix = "$lastCd ; "; Window = $win }
            }
        }
        if ($outerSeps.Count -gt 0) {
            $lastSep = $outerSeps[$outerSeps.Count - 1]
            $outerPfx = $pfx.Substring(0, $lastSep.Index + $lastSep.Length)
            $outerCd = $(if ($outerPfx -match $chdirAt) { Get-ChdirTargetRaw $outerPfx } else { "" })
            if ($outerCd -and ($priorChdirs.Count -eq 0 -or [System.IO.Path]::IsPathRooted($outerCd))) {
                [pscustomobject]@{ ScanPrefix = $outerPfx; Window = $win }
            }
            elseif ($outerPfx -notmatch $chdirAt -and $priorChdirs.Count -gt 0) {
                # No chdir on this line before the bracket: stand in the earlier line's, as above.
                $lastCd = $priorChdirs[$priorChdirs.Count - 1]
                $lastCdTarget = Get-ChdirTargetRaw $lastCd
                if ($lastCdTarget -and ([System.IO.Path]::IsPathRooted($lastCdTarget) -or $priorChdirs.Count -eq 1)) {
                    [pscustomobject]@{ ScanPrefix = "$lastCd ; $outerPfx"; Window = $win }
                }
            }
        }
    }
    $plain = [pscustomobject]@{ ScanPrefix = $pfx; Window = $win }
    if ($priorChdirs.Count -eq 0) { return $plain }
    # A `-C` FOLD THAT ENDS ABSOLUTE DOES NOT DEPEND ON WHERE THE SHELL STANDS (BACKLOG #5655 step 3),
    # so where the directory is unknown the plain reading is still returned for it. Without this, an
    # earlier line's chdir in parentheses, `(cd x && ls)`, switched the reading off and a single-quoted
    # `git -C '<p>' reset --hard` on the next line was allowed. (Under Bash that chdir is a subshell's;
    # under the PowerShell tool `(Set-Location <p>)` moves the shell, and a relative `-C` after it is
    # still not read -- see WHAT IT DOES NOT READ.) Not where the window also names a work tree or git
    # dir in a spelling the regex below matches. Git roots a relative one against the `-C` directory,
    # not the unknown one, but such a window is left unread all the same; WHAT IT DOES NOT READ lists
    # shapes that allows. A quote-joined spelling such as `''--git-dir=` is not matched, so its window
    # is read. The fold does not skip a `-C` inside a closed `$( )`, a known false deny listed under
    # KNOWN FALSE DENIES.
    $foldC = Get-WindowFoldRaw '' $win
    $absC = $foldC -and [System.IO.Path]::IsPathFullyQualified($foldC) -and
        $win -notmatch '(?:^|\s)(?:--work-tree|--git-dir|GIT_WORK_TREE=|GIT_DIR=)'
    if ($pfx -match $chdirAt) {
        $own = Get-ChdirTargetRaw $pfx
        if (($own -and [System.IO.Path]::IsPathRooted($own)) -or $absC) { $plain }
        return
    }
    $last = $priorChdirs[$priorChdirs.Count - 1]
    $lastTarget = Get-ChdirTargetRaw $last
    if (-not $lastTarget -or (-not [System.IO.Path]::IsPathRooted($lastTarget) -and $priorChdirs.Count -gt 1)) {
        if ($absC) { return $plain }
        return
    }
    [pscustomobject]@{ ScanPrefix = "$last ; $pfx"; Window = $win }
}

# The index of the LAST `git` or `git.exe` word before $At, in any case on Windows, or -1. No
# position or group test: the reading rule 3c's added reading had before the owning-word search. Rule
# 3c's later-disarm filter reads only this word, because switching it to Get-GitWordBefore dropped a
# later disarm owned by `/usr/bin/git`, or one after a stray `)` (review round 73e9b81f0a); its window
# reads both words.
function Get-AnyGitWordBefore([string]$Scan, [int]$At) {
    $opts = $(if ($IsWindows) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else {
            [System.Text.RegularExpressions.RegexOptions]::None })
    $words = [regex]::Matches($Scan.Substring(0, $At), '\bgit(\.exe)?\b', $opts)
    $(if ($words.Count -gt 0) { $words[$words.Count - 1].Index } else { -1 })
}

# The index of the git WORD that owns the text at $At, or -1 (review round c17b991ada).
#
# A WORD AT COMMAND POSITION: after the line start, whitespace or a separator or opener, and followed
# by whitespace or the end, so `--git-dir`, `$(pwd)/.git` and a `/git/` path segment are not one. The
# `.exe` suffix is read in any case, and on Windows the word too, since `GIT` and `git.EXE` run
# git.exe there.
#
# NOT INSIDE A GROUP THAT CLOSES BEFORE $At. The last such word is not always the owner: in
# `git -C '<p>' -c user.name=$(git config user.name) reset --hard` the inner git sits in a `$( )`
# that closes before `reset`, and taking it as owner dropped the quoted `-C`. A word with more
# closers than openers between it and $At is skipped, and the search goes on leftwards.
function Get-GitWordBefore([string]$Scan, [int]$At) {
    $opts = $(if ($IsWindows) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else {
            [System.Text.RegularExpressions.RegexOptions]::None })
    $words = [regex]::Matches($Scan.Substring(0, $At), '(?<=^|[\s;&|({])git(?i:\.exe)?(?=\s|$)', $opts)
    for ($i = $words.Count - 1; $i -ge 0; $i--) {
        $between = $Scan.Substring($words[$i].Index, $At - $words[$i].Index)
        $closers = ([regex]::Matches($between, '[)}]')).Count
        $openers = ([regex]::Matches($between, '[({]')).Count
        if ($closers -le $openers) { return $words[$i].Index }
    }
    -1
}

# A TRUE command separator: `;`, `|`, `||`, `&&` or a lone `&`, never the `&` of `2>&1` or `&>`. Rule
# 3d's spelling of the same test, which it states the reason for.
function Test-TrueSeparatorIn([string]$Text) {
    $Text -match '(?:;|\|\|?|&&|(?<![<>&])&(?![>&]))'
}

# THE ADDED WHOLE-COMMAND READINGS OF RULES 3c, 3d, 3 AND 3b (BACKLOG #5655 step 3). Each string this
# returns is judged by those rules in turn, the command as given FIRST and unchanged, so a reading here
# can only add a deny: the rules exit on a deny and fall through on an allow, and the first pass is the
# one the gate made before this existed. A later string is returned only where it differs.
#
# THE SPELLINGS IT REWRITES, each measured ALLOW from outside the primary, or from the primary where
# the cwd decides, before this reading:
#   * A GIT WORD THE OWNING-WORD SEARCH SKIPS. `\git` (posix) and a path-qualified `/usr/bin/git` or
#     `C:/x/git.exe`, and on Windows and macOS `GIT` or `git.EXE`, are rewritten to `git` (`\git -C '<p>'
#     -c user.name=$(git log -1) config <key>`; `cd <p> && git -C <o> log $(\git reset --hard)`) only
#     where two things hold. The word follows the line start, a separator, an opener, `$(` or a
#     posix backtick, with only blanks and plain `NAME=value` assignments between; under PowerShell a
#     backtick escapes the next character, so `` `GIT `` is not rewritten there, nor is `. GIT`. A
#     value holding a blank, even a quoted one, `=`, a parenthesis, `;`, `&` or `|` is not plain, so
#     `X=$(pwd) GIT reset --hard`
#     and `X=a=b GIT reset --hard` keep `GIT`, and so does the outer reading's `X=_ GIT reset --hard`,
#     which is not respelled. After a keyword or a prefix command, at least `then`, `do`, `!`, `time`,
#     `env` and `exec`, it is not rewritten (`if true; then GIT reset --hard; fi`). And the walk reads
#     the word as code, not as quoted text: inside double quotes it is rewritten only within a
#     `"$( )"`, and in an unquoted posix heredoc body it is not rewritten at all, inside a `$( )` or a
#     backtick there included (`cat <<EOF`, then `$(GIT reset --hard)`). A path with whitespace in
#     it, which must be quoted to run (`& 'C:\Program Files\Git\cmd\git.exe'`), is not rewritten.
#   * A BACKTICK SUBSTITUTION (posix only; in PowerShell a backtick is the escape character), rewritten
#     to `$( )`, which the rules already read as an inner invocation (`cd <p> && git -C <o> log
#     `` `git reset --hard` ``; from the primary, `git -C <o> log `` `git config <key>` ``).
#   * AN INNER INVOCATION READ IN THE WRONG PLACE. A hoisted string per git-bearing `$( )`, described
#     at the loop below, stands the inner command where the shell runs it.
#   * AN INNER INVOCATION IN THE OUTER ONE'S FLAGS. A last string replaces with the word `_` each
#     closed one-line `$( )` that holds no bracket, quoted or not, and that starts where the walk reads
#     code or double-quoted text, repeating so a nested one goes from the inside out. One holding a
#     bracket, such as `$(git config user.name | tr -d '()')`, stays in place, so its inner `config` can
#     still anchor the disarm match. Otherwise the outer invocation is read without it (`git -C '<p>' -c
#     user.name=$(git config user.name) config <key>`, where the inner `config` anchored the disarm
#     match; `git --git-dir='<p>/.git' -c user.name=$( git log -1) config <key>`; the same behind
#     `GIT_DIR='<p>/.git'`). The inner invocations are judged by the earlier strings.
#   * A WORD THE SHELL JOINS, AN ENVIRONMENT `-c`, AND THE JOINED OUTER TEXT (BACKLOG #5588,
#     #5655 step 7). Get-JoinedWordsReading's string, the environment reading's, and the joined
#     reading of the outer string; each says what it reads at its own call below, and
#     tests/test_worktree_gate_shell_words.py holds their measured rows.
#
# COST: each string is a full pass of the four rules, and a command can yield up to fourteen (the
# command, the rewrite, the joined and environment readings, eight hoists, the outer reading and
# its joined reading; eleven before BACKLOG #5588 and #5655 step 7 added three). A hoist carries the text before its cut, so a
# pass re-reads that text and re-asks git about the invocations in it; Invoke-GitRead's note says
# which answers it keeps. A hoist is not cut down to its own segment: the text before it carries the
# chdir and the assignments the hoist exists to read (`cd <p> && echo $(date); git -C <o> log $(git
# reset --hard)`). Before the cache, the Lander measured 7.8 s, 1.7 s and 1.5 s commands taking 26.3 s,
# 19.9 s and 11.8 s (review of 2026-11-23). Review round 62fa86c0fa measured nine lines whose `-C`
# names an existing directory that is not a repository at 108 git calls and 20.7 s, against 20 calls
# and 4.6 s at origin/main in that round's run on that day's load, when a failure that was not kept
# was asked again on every ask in both passes; the rewritten pass now asks it once per pass
# (Invoke-GitRead's note). With the cache as it now
# stands, keeping no failure in Invoke-GitRead's given pass (Lander hold of 2026-11-24), one run of the seven TIMED shapes
# in tests/test_worktree_gate_added_command_readings.py on a heavily loaded Windows box on 2026-11-24,
# against the BASELINE commit 1983d8eb79a and against cf790ecc157 before the cache: 30.3 s (21.9 s,
# 97.8 s) for that existing-non-repository shape; 24.5 s (17.5 s, 62.2 s) for nine lines whose `-C`
# paths name no directory, which review round 2c9e3d7a9b had timed at 44.1 s; 11.9 s (2.1 s, 16.7 s)
# and 14.4 s (5.2 s, 21.9 s) for the two one-line nine-hoist shapes, whose `-C` paths name no
# directory; and 2.7 s to 6.5 s (2.3 s to 18.4 s, 53.1 s to 85.1 s) for the other three. The first two
# ran past the 20 s proof wait in that run, and BASELINE ran past it on the first. The shapes whose
# `-C` fails stay slower than BASELINE: the rewritten pass asks again a question the given pass
# already asked, a hoist asks about a `-C` no BASELINE pass named, and every hoist costs a pass of the
# rules over the text before its cut. These are single runs on one box, not bounds.
# A run past the shell entry's 20 s proof wait makes the entry start its own gate run, so the wait
# and that run share the 60 s timeout, and past it a slow run blocks the command rather than letting
# it through (install-gate.ps1 installs `onFailure = block`).
#
# A REWRITE IS TEXT, NOT A PARSE. Get-QuoteStateMap marks what the shell takes literally -- single
# quotes, posix `$'...'`, an escaped character, a posix `#` comment, a quoted-delimiter posix heredoc
# body, a PowerShell `@' '@` here-string -- and no rewrite starts there, so a backticked command NAMED
# in a single-quoted message or a data heredoc is not read as run. Known misreadings, at least these
# (review round b16150a498): a heredoc delimiter holding a character outside `\w` (`<<'END-X'`), a
# heredoc opened inside parentheses, and a PowerShell `@" "@` here-string holding an odd number of
# quotes. Each reads text the shell takes literally as code, which is a false deny where that text
# holds a rewritable shape. Each can also open a quote the shell never opens, at the apostrophe of a
# `don't` in the body or at the odd quote, and read the code after it as literal, so a shape the
# rewrites would refuse there is allowed as it was before them. The Lander measured three such
# allows on 2026-11-23: `cat <<'END-X'`, a body line `don't`, `END-X`, then `cd <p> && git -C <o> log
# `` `git reset --hard` ``; the same heredoc opened inside `( )`; and an `@" "@` here-string holding
# `"hi` and `it's`, then `cd <p>; echo $(Get-Date); git -C <o> log $(git reset --hard)`. Inside
# DOUBLE quotes, and in an unquoted posix heredoc body, a posix backtick and a `$( )` do run, so a
# backtick span is respelled `$( )` there and a `$( )` is hoisted: `git commit -m "see `git reset
# --hard`"` in the primary is refused, because bash runs that reset. A `GIT` in a backtick span inside
# double quotes, or anywhere in an unquoted heredoc body, keeps its spelling, as the first bullet above
# says, and the hoist matches `git` case-sensitively, so that span is not hoisted. A
# backtick span holding an unpaired quote or a line break is not rewritten, since whether and where it
# runs then depends on parsing this walk does not do.
#
# WHAT A MISREADING COSTS. The walk is a second, smaller quoting model beside Remove-QuotedSpans', and
# it can disagree with the shell. Where it calls code literal, a rewrite is skipped and that reading is
# lost, so a shape the rewrites would refuse is allowed as it was before them; where it calls literal
# text code, or `_` stands where a path was, the cost is a false deny. Neither can remove a deny, because
# the command as given is judged first, by the readings that ran before this existed. At least these
# are not rewritten or not refused: a single-quoted interpreter payload (`bash -c '... `git reset
# --hard` ...'`, which the scan recurses into as code); a hoist of a `$( )` with a bracket inside it;
# a bare verb as the last word of a hoisted command (`$(git stash)`, `$(git reset)`), read as the
# command as given reads it, so as no verb; any judged `$( )` after the first eight; and a command
# longer than $maxRewrite characters.
function Get-QuoteStateMap([string]$Text, [string]$Convention) {
    # One character per input character: N code, D double-quoted or heredoc text that still expands,
    # S literal, E a character an escape makes literal.
    $posix = $Convention -eq 'posix'
    $esc = $(if ($Convention -eq 'pwsh') { [char]'`' } else { [char]'\' })
    $map = [char[]]::new($Text.Length)
    $heredoc = [regex]::new('\G(?<!<)<<(-?)[ \t]*(?:''(\w+)''|"(\w+)"|\\(\w+)|(\w+))')
    $pending = [System.Collections.Generic.List[object]]::new()
    # The open `$( )` substitutions, each with the state and bracket depth its `)` returns to.
    $subs = [System.Collections.Generic.List[object]]::new()
    $depth = 0
    $state = 'N'
    $i = 0
    while ($i -lt $Text.Length) {
        $c = $Text[$i]
        if ($state -eq 'S' -or $state -eq 'A') {
            $map[$i] = 'S'
            # Inside posix $'...' a backslash escapes, a quote included.
            if ($state -eq 'A' -and $c -eq [char]'\' -and $i + 1 -lt $Text.Length) { $map[$i + 1] = 'S'; $i += 2; continue }
            if ($c -eq [char]"'") {
                if ($Convention -eq 'pwsh' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq [char]"'") {
                    $map[$i + 1] = 'S'; $i += 2; continue
                }
                $state = 'N'
            }
            $i++; continue
        }
        if ($c -eq $esc -and $i + 1 -lt $Text.Length) {
            $map[$i] = $state; $map[$i + 1] = 'E'; $i += 2; continue
        }
        $opensSub = $c -eq [char]'$' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq [char]'('
        if ($state -eq 'D') {
            $map[$i] = 'D'
            if ($c -eq [char]'"') { $state = 'N' }
            elseif ($opensSub) {
                # Quoting starts afresh inside `"$( )"`, as Find-SubstitutionEnd says; the `)` that
                # closes it returns here.
                $subs.Add([pscustomobject]@{ State = 'D'; Depth = $depth }); $depth = 0
                $map[$i + 1] = 'N'; $state = 'N'; $i += 2; continue
            }
            $i++; continue
        }
        $map[$i] = 'N'
        if ($opensSub) {
            $subs.Add([pscustomobject]@{ State = 'N'; Depth = $depth }); $depth = 0
            $map[$i + 1] = 'N'; $i += 2; continue
        }
        if ($c -eq [char]'(') { $depth++; $i++; continue }
        if ($c -eq [char]')') {
            if ($depth -gt 0) { $depth-- }
            elseif ($subs.Count -gt 0) {
                $back = $subs[$subs.Count - 1]; $subs.RemoveAt($subs.Count - 1)
                $state = $back.State; $depth = $back.Depth
            }
            $i++; continue
        }
        if ($posix -and $c -eq [char]'$' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq [char]"'") {
            $map[$i + 1] = 'S'; $state = 'A'; $i += 2; continue
        }
        if ($c -eq [char]"'") { $map[$i] = 'S'; $state = 'S'; $i++; continue }
        if ($c -eq [char]'"') { $map[$i] = 'D'; $state = 'D'; $i++; continue }
        if ($Convention -eq 'pwsh' -and $c -eq [char]'<' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq [char]'#') {
            # A PowerShell block comment, up to its `#>`.
            $close = $Text.IndexOf('#>', $i + 2, [System.StringComparison]::Ordinal)
            $stop = $(if ($close -lt 0) { $Text.Length } else { $close + 2 })
            for ($j = $i; $j -lt $stop; $j++) { $map[$j] = 'S' }
            $i = $stop; continue
        }
        if ($c -eq [char]'#' -and ($i -eq 0 -or " `t`r`n;&|(".Contains([string]$Text[$i - 1]))) {
            # A comment, in either shell, runs to the end of its line; the line break stays code, for a
            # pending heredoc.
            while ($i -lt $Text.Length -and $Text[$i] -ne [char]"`n") { $map[$i] = 'S'; $i++ }
            continue
        }
        # Not inside brackets, where `<<` is an arithmetic shift (`$((1<<2))`), not a heredoc.
        if ($posix -and $c -eq [char]'<' -and $depth -eq 0) {
            $h = $heredoc.Match($Text, $i)
            if ($h.Success) {
                $quoted = -not $h.Groups[5].Success
                $delim = @($h.Groups[2].Value, $h.Groups[3].Value, $h.Groups[4].Value, $h.Groups[5].Value) |
                    Where-Object { $_ } | Select-Object -First 1
                $pending.Add([pscustomobject]@{ Delim = $delim; Dash = ($h.Groups[1].Value -eq '-'); Body = $(if ($quoted) { 'S' } else { 'D' }) })
            }
        }
        if ($Convention -eq 'pwsh' -and $c -eq [char]'@' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq [char]"'") {
            $close = [regex]::new("\n'@").Match($Text, $i)
            $stop = $(if ($close.Success) { $close.Index + $close.Length } else { $Text.Length })
            for ($j = $i; $j -lt $stop; $j++) { $map[$j] = 'S' }
            $i = $stop; continue
        }
        if ($c -eq [char]"`n" -and $pending.Count -gt 0) {
            # The heredoc bodies that start on the next line, each up to its delimiter: literal where the
            # delimiter was quoted, expanding (a quote there opens nothing) where it was not.
            $j = $i + 1
            foreach ($hd in $pending) {
                while ($j -lt $Text.Length) {
                    $eol = $Text.IndexOf([char]"`n", $j)
                    $lineEnd = $(if ($eol -lt 0) { $Text.Length } else { $eol + 1 })
                    $line = $Text.Substring($j, $lineEnd - $j).TrimEnd("`r", "`n")
                    if ($hd.Dash) { $line = $line.TrimStart("`t") }
                    $isEnd = $line -ceq $hd.Delim
                    $k = $j
                    while ($k -lt $lineEnd) {
                        $map[$k] = $(if ($isEnd) { [char]'S' } else { [char]$hd.Body })
                        # In an expanding body a backslash still escapes the next character.
                        if (-not $isEnd -and $hd.Body -eq 'D' -and $Text[$k] -eq [char]'\' -and $k + 1 -lt $lineEnd) {
                            $map[$k + 1] = 'E'; $k += 2; continue
                        }
                        $k++
                    }
                    $j = $lineEnd
                    if ($isEnd) { break }
                }
            }
            $pending.Clear()
            $i = $j; continue
        }
        $i++
    }
    , $map
}

# Get-AddedCommandReadings' rewrite of each match of $Pattern that starts where $Map says the shell
# reads code (N, or D under -InDouble), to $With. A match starting anywhere else is not taken, and the
# search resumes one character after its start, so it cannot swallow a real opener after it.
function Edit-UnquotedMatches([string]$Text, [char[]]$Map, [string]$Pattern, [string]$With,
                              [System.Text.RegularExpressions.RegexOptions]$Options, [switch]$InDouble) {
    $re = [regex]::new($Pattern, $Options)
    $out = [System.Text.StringBuilder]::new()
    $from = 0
    $pos = 0
    while ($pos -le $Text.Length) {
        $m = $re.Match($Text, $pos)
        if (-not $m.Success) { break }
        $st = $(if ($m.Index -lt $Map.Length) { $Map[$m.Index] } else { [char]'S' })
        if (-not ($st -eq [char]'N' -or ($InDouble -and $st -eq [char]'D'))) { $pos = $m.Index + 1; continue }
        [void]$out.Append($Text, $from, $m.Index - $from)
        [void]$out.Append($m.Result($With))
        $from = $m.Index + $m.Length
        $pos = [Math]::Max($from, $m.Index + 1)
    }
    [void]$out.Append($Text, $from, $Text.Length - $from)
    $out.ToString()
}

# ---------------------------------------------------------------------------------------------------
# THE SHELL'S OWN WORDS (BACKLOG #5588, #5643, #5655). The readers above take a word whose quoting is
# one plain span, `'...'` or `"..."`, but the shell also joins pieces and drops escapes, so
# `core.hooks""Path`, `-C ''<p>`, `-C $'<p>'`, `"<tmp>/Primary-"wt` and `<tmp>/x\;y/../<wt>` name a
# key or path no reader saw, and each was ALLOWED on origin/main 2c5ee633840. This walk splits and
# unquotes a text the way bash (any convention but `pwsh`) or PowerShell does, for two added readings:
# Get-AddedCommandReadings' joined reading and rule 3d's shell-word victim. A token is a Blank, an Op (a
# separator, bracket or redirect character the shell reads as code), a Comment, or a Word with Raw (as
# given), Value (what the shell passes; $null where an expansion, a glob, a brace, a leading tilde, a
# PowerShell comma or splat, or an escape this walk does not decode leaves it undecidable) and Odd (its
# quoting is not one plain span: an escape, an ANSI-C span, a doubled quote, or joined pieces).
# It returns $null, so neither reading is made, for what it does not model, at least: an unterminated
# quote, a posix `<<` (heredoc or here-string), a `$( )`, `${ }` or posix backtick substitution, and a
# PowerShell block comment or here-string. -UntilOp stops at the first Op or Comment and reads no
# further, and at one of those constructs it returns the words read so far, then an undecidable one.
# A misreading costs a false deny, never an allow: both readings run after every reading the gate made
# before them and only add to those.
function Read-ShellWords([string]$Text, [string]$Convention, [switch]$UntilOp) {
    $posix = $Convention -ne 'pwsh'
    $esc = $(if ($posix) { [char]'\' } else { [char]'`' })
    $opChars = $(if ($posix) { ';&|()<>' } else { ';&|()<>{}' })
    $blanks = " `t`r`n"
    $toks = [System.Collections.Generic.List[object]]::new()
    # Under -UntilOp a construct this walk does not read ends it there, as an undecidable word, so the
    # words already read are kept: a heredoc or `${ }` AFTER a victim does not hide it.
    $cut = [pscustomobject]@{ Kind = 'Word'; Raw = ''; Odd = $true; Value = $null }
    $n = $Text.Length
    $i = 0
    while ($i -lt $n) {
        $c = $Text[$i]
        if ($blanks.IndexOf($c) -ge 0) {
            $s = $i
            while ($i -lt $n -and $blanks.IndexOf($Text[$i]) -ge 0) { $i++ }
            $toks.Add([pscustomobject]@{ Kind = 'Blank'; Raw = $Text.Substring($s, $i - $s) }); continue
        }
        if ($opChars.IndexOf($c) -ge 0) {
            if ($c -eq [char]'<' -and $i + 1 -lt $n) {
                if ($posix -and $Text[$i + 1] -eq [char]'<') { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                if (-not $posix -and $Text[$i + 1] -eq [char]'#') { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
            }
            if ($UntilOp) { break }
            $toks.Add([pscustomobject]@{ Kind = 'Op'; Raw = [string]$c }); $i++; continue
        }
        if ($c -eq [char]'#') {
            if ($UntilOp) { break }
            $s = $i
            while ($i -lt $n -and $Text[$i] -ne [char]"`n") { $i++ }
            $toks.Add([pscustomobject]@{ Kind = 'Comment'; Raw = $Text.Substring($s, $i - $s) }); continue
        }
        if (-not $posix -and $c -eq [char]'@' -and $i + 1 -lt $n -and '"'''.IndexOf($Text[$i + 1]) -ge 0) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
        $s = $i
        $sb = [System.Text.StringBuilder]::new()
        $ok = $true; $odd = $false; $spans = 0; $bare = 0
        while ($i -lt $n) {
            $c = $Text[$i]
            if ($blanks.IndexOf($c) -ge 0 -or $opChars.IndexOf($c) -ge 0) { break }
            if ($c -eq $esc) {
                if ($i + 1 -ge $n) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                $odd = $true
                $nx = $Text[$i + 1]
                # A posix backslash-newline joins the lines; inside a PowerShell word a backtick-newline
                # passes the newline (measured with pwsh 7.6), so the word is left undecided there.
                if (-not $posix -and $i -gt $s -and "`r`n".IndexOf($nx) -ge 0) { $ok = $false }
                if ($nx -eq [char]"`n") { $i += 2; continue }
                if ($nx -eq [char]"`r" -and $i + 2 -lt $n -and $Text[$i + 2] -eq [char]"`n") { $i += 3; continue }
                # A PowerShell escape such as `n stands for a control character, not its letter.
                if (-not $posix -and '0abefnrtuv'.IndexOf($nx) -ge 0) { $ok = $false }
                [void]$sb.Append($nx); $bare++; $i += 2; continue
            }
            if ($posix -and $c -eq [char]'`') { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
            if ($c -eq [char]'$') {
                $nx = $(if ($i + 1 -lt $n) { $Text[$i + 1] } else { [char]0 })
                if ($nx -eq [char]'(' -or $nx -eq [char]'{') { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                if ($posix -and $nx -eq [char]"'") {
                    # ANSI-C quoting: a backslash escapes. Only an escape that stands for the one printing
                    # character after it is decoded; any other leaves the word undecidable.
                    $odd = $true; $spans++; $i += 2
                    while ($true) {
                        if ($i -ge $n) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                        $q = $Text[$i]
                        if ($q -eq [char]"'") { $i++; break }
                        if ($q -eq [char]'\') {
                            if ($i + 1 -ge $n) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                            if ("\'`"?".IndexOf($Text[$i + 1]) -ge 0) { [void]$sb.Append($Text[$i + 1]) } else { $ok = $false }
                            $i += 2; continue
                        }
                        [void]$sb.Append($q); $i++
                    }
                    continue
                }
                $ok = $false; [void]$sb.Append($c); $i++; continue
            }
            if ($c -eq [char]"'" -or $c -eq [char]'"') {
                # POWERSHELL ENDS A WORD THAT STARTS WITH A QUOTE AT ITS CLOSING QUOTE, measured with
                # pwsh 7 on 2026-11-29: `''"<p>"` passes two arguments, `` and `<p>`, while `a''b` passes
                # one, `ab`. So there the quoted span is the whole word when it comes first.
                $wordIsSpan = (-not $posix -and $i -eq $s)
                $spans++; $i++
                while ($true) {
                    if ($i -ge $n) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                    $q = $Text[$i]
                    if ($q -eq $c) {
                        # PowerShell writes a quote inside its own kind of quotes by doubling it.
                        if (-not $posix -and $i + 1 -lt $n -and $Text[$i + 1] -eq $c) { [void]$sb.Append($q); $odd = $true; $i += 2; continue }
                        $i++; break
                    }
                    if ($c -eq [char]'"') {
                        if ($posix -and $q -eq [char]'`') { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                        if ($q -eq [char]'$') {
                            if ($i + 1 -lt $n -and ($Text[$i + 1] -eq [char]'(' -or $Text[$i + 1] -eq [char]'{')) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                            $ok = $false
                        }
                        elseif ($q -eq $esc) {
                            if ($i + 1 -ge $n) { return $(if ($UntilOp) { $toks.Add($cut); $toks.ToArray() } else { $null }) }
                            $e = $Text[$i + 1]
                            $odd = $true
                            if ($posix) {
                                # Inside bash's double quotes a backslash escapes only these; before any
                                # other character both stay.
                                if ($e -eq [char]"`n") { $i += 2; continue }
                                if ('$`"\'.IndexOf($e) -lt 0) { [void]$sb.Append($q) }
                            }
                            elseif ('0abefnrtuv'.IndexOf($e) -ge 0) { $ok = $false }
                            [void]$sb.Append($e); $i += 2; continue
                        }
                    }
                    [void]$sb.Append($q); $i++
                }
                if ($wordIsSpan) { break }
                continue
            }
            if ('*?['.IndexOf($c) -ge 0 -or ($posix -and '{}'.IndexOf($c) -ge 0) -or ($c -eq [char]'~' -and $i -eq $s) -or
                (-not $posix -and ($c -eq [char]',' -or ($c -eq [char]'@' -and $i -eq $s)))) { $ok = $false }
            [void]$sb.Append($c); $bare++; $i++
        }
        if ($spans -gt 1 -or ($spans -eq 1 -and $bare -gt 0)) { $odd = $true }
        $toks.Add([pscustomobject]@{
                Kind = 'Word'; Raw = $Text.Substring($s, $i - $s); Odd = $odd
                Value = $(if ($ok) { $sb.ToString() } else { $null })
            })
    }
    , $toks.ToArray()
}

# Get-AddedCommandReadings' JOINED reading: every Odd word Read-ShellWords can decide, respelled the way
# the readers above read best -- bare where its value is plain text, in double quotes where it holds a
# blank or a single quote but nothing double quotes would change and no separator ($quotable says
# which) -- and every other character as given.
# $null where the walk reads nothing or no word changes.
function Get-JoinedWordsReading([string]$Cmd, [string]$Convention) {
    $posix = $Convention -ne 'pwsh'
    # With no quote and no escape character no word is Odd, so the walk could change nothing.
    if ($Cmd.IndexOfAny([char[]]@([char]"'", [char]'"', $(if ($posix) { [char]'\' } else { [char]'`' }))) -lt 0) { return $null }
    $toks = Read-ShellWords $Cmd $Convention
    if ($null -eq $toks) { return $null }
    $plainText = $(if ($posix) { '\A[A-Za-z0-9_./:+=%-]+\z' } else { '\A[A-Za-z0-9_./:+=%\\-]+\z' })
    # NO SEPARATOR, BRACKET OR REDIRECT IN A RESPELLED QUOTED WORD: rule 3d's first reading and other
    # quote-blind splits cut at one even inside quotes, so moving one into or out of a quote moves the
    # cut. `<o>/nope\&& echo -- <wt>` spelled `"<o>/nope&"& echo -- <wt>` lost its `&&` and read `<wt>`.
    # NOR A BLANK OR A SINGLE QUOTE: the raw readers end a double-quoted `-C` value at a blank, so
    # `-C <p>' copy'` spelled `-C "<p> copy"` read `<p>` and refused a command on another repository,
    # and a `bash -c` payload spelled in double quotes read its own single-quoted `-C` as none.
    $quotable = $(if ($posix) { '\A[^\s''"$`\\;&|<>(){}#*?\[\]\u201C\u201D\u201E]+\z' } else { '\A[^\s''"$`;&|<>(){}#*?\[\]\u201C\u201D\u201E]+\z' })
    $sb = [System.Text.StringBuilder]::new()
    $changed = $false
    foreach ($t in $toks) {
        $out = $t.Raw
        if ($t.Kind -eq 'Word' -and $t.Odd -and $t.Value) {
            if ($t.Value -cmatch $plainText) { $out = $t.Value }
            elseif ($t.Value -cmatch $quotable) { $out = '"' + $t.Value + '"' }
        }
        if ($out -cne $t.Raw) { $changed = $true }
        [void]$sb.Append($out)
    }
    if ($changed) { $sb.ToString() } else { $null }
}

# RULE 3d's SHELL-WORD VICTIM (BACKLOG #5643 added item 2): the worktree named after `worktree
# remove|move`, read by Read-ShellWords up to the first separator the shell reads as code -- the word
# after `--`, and the first word that is not a flag. Empty where a word before it is undecidable.
function Get-ShellWordVictims([string]$After, [string]$Convention) {
    $toks = Read-ShellWords $After $Convention -UntilOp
    if ($null -eq $toks) { return }
    $words = @($toks | Where-Object { $_.Kind -eq 'Word' })
    $found = [System.Collections.Generic.List[string]]::new()
    # Under each of Get-WorktreeVictimTokens' comparisons ($victimCmps), as it reads its tokens.
    foreach ($cmp in $victimCmps) {
        for ($i = 0; $i -lt $words.Count; $i++) {
            $v = $words[$i].Value
            if ($null -eq $v) { break }
            if ([string]::Equals($v, '--', [System.StringComparison]::Ordinal)) {
                if ($i + 1 -lt $words.Count -and $words[$i + 1].Value -and -not $found.Contains($words[$i + 1].Value)) {
                    $found.Add($words[$i + 1].Value)
                }
                break
            }
            if ($v -and -not $v.StartsWith('-', $cmp)) {
                if (-not $found.Contains($v)) { $found.Add($v) }
                break
            }
        }
    }
    $found.ToArray()
}

function Get-AddedCommandReadings([string]$Cmd, [string]$Convention) {
    $Cmd
    # The walks below are character loops inside the hook's timeout, so a longer command is judged as
    # given only (measured: a 78 KB heredoc took 18 s through an earlier draft of these readings).
    $maxRewrite = 32768
    if ($Cmd.Length -gt $maxRewrite) { return }
    # Where `GIT` runs git: a Windows volume, and macOS's default case-insensitive one.
    $opts = $(if ($IsWindows -or $IsMacOS) { [System.Text.RegularExpressions.RegexOptions]::IgnoreCase } else {
            [System.Text.RegularExpressions.RegexOptions]::None })
    $plain = [System.Text.RegularExpressions.RegexOptions]::None
    # After the line start, a separator or opener, `$(` or a backtick, then blanks and plain `NAME=value`
    # assignments (the first bullet of the note above says which values are plain); not after a
    # keyword or a prefix command such as `then` or `env`. A word ending `/git` elsewhere, such as a
    # `cd` target, is left alone. Only where the walk reads code (no -InDouble), so
    # a `GIT` in double quotes outside a `"$( )"`, or in an unquoted heredoc body, keeps its spelling.
    $at = '(?<=(?:^|[;&|({\r\n`]|\$\()[ \t]*(?:[A-Za-z_][A-Za-z0-9_]*=[^\s;&|()=]*[ \t]+)*)'
    $qualifier = $(if ($Convention -eq 'posix') { '(?:\\|[^\s;&|(){}''"`$<>=]*[\\/])?' } else { '(?:[^\s;&|(){}''"`$<>=]*[\\/])?' })
    # Each step walks the quoting only where its pattern can change something.
    $gitWord = "$at$qualifier(?<![\w.-])git(?i:\.exe)?(?=[\s;&|)}``]|$)"
    $named = $Cmd
    if (@([regex]::Matches($Cmd, $gitWord, $opts) | Where-Object { $_.Value -cne 'git' }).Count -gt 0) {
        $named = Edit-UnquotedMatches $Cmd (Get-QuoteStateMap $Cmd $Convention) $gitWord 'git' $opts
    }
    $namedMap = $null
    if ($Convention -eq 'posix' -and $named.Contains([char]'`')) {
        # A one-line span opened by a backtick the shell runs, with its quotes paired: an odd quote
        # inside one leaves bash looking for its match, and such a command does not run at all.
        $before = $named
        $namedMap = Get-QuoteStateMap $named $Convention
        $named = Edit-UnquotedMatches $named $namedMap `
            '`((?:[^`''"\r\n]|''[^''\r\n]*''|"[^"`\r\n]*")*)`' '$$($1)' $plain -InDouble
        if ($named -cne $before) { $namedMap = $null }
    }
    if ($named -cne $Cmd) { $named }
    # THE JOINED READING (BACKLOG #5588, #5643, #5655): each word whose quoting is not one plain span,
    # spelled as the shell passes it; Get-JoinedWordsReading says how. It reads nothing in a command
    # holding a substitution, so it does not meet the hoists below.
    $joined = Get-JoinedWordsReading $named $Convention
    if ($joined -and $joined -cne $Cmd -and $joined -cne $named) { $joined }
    # THE ENVIRONMENT'S `-c` (#8240 item 47, under BACKLOG #5588). git takes GIT_CONFIG_COUNT with
    # GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>, and GIT_CONFIG_PARAMETERS, as `-c` overrides, so
    # `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/nope git commit` in the
    # primary was ALLOWED on origin/main 2c5ee633840, in each host's spelling. An assignment to one of
    # them is read where it can set the variable, at least: at the start of a command after other assignments,
    # after `then`, `do`, `else`, `elif`, `!` or `time`, as an argument of `env` (after its options), `export`, `declare`, `typeset`, `readonly`, `local` or `set`, quoted or
    # not, and as PowerShell's `$env:` or `${env:}`. Where its value, with quotes and escapes dropped,
    # names a key on rule 3c's disarm list, every `git` word after it, path-qualified or inside a
    # quoted payload included, is spelled `git -c <key>=`, so rule 3c judges the `-c` git would apply.
    # Not read, at least: a name set without `=` (`Set-Item env:...`, `SetEnvironmentVariable`), a key
    # held in a variable, a git run without a `git` word after the assignment (`"git"`, a script, an
    # interpreter that runs git), and a key outside the disarm list. A one-command prefix assignment
    # is read as if it were exported, and a `git` in prose after it is read too: false denies, never
    # an allow.
    $envCfg = $null
    $envKey = $null
    $envHits = [regex]::Matches($named, '(?<=(?:^|[;&|(){}\r\n`!]|\b(?:then|do|else|elif|time|export|declare|typeset|readonly|local|set)\b|\benv\b(?:[ \t]+[^\s;&|]+)*?)[ \t]*(?:(?:-\S+|[A-Za-z_]\w*=\S*|''[^''\r\n]*''|"[^"\r\n]*")[ \t]+)*[''"]?|\$\{?env:)GIT_CONFIG_(?:KEY_\d+|PARAMETERS)\}?[''"]?[ \t]*=[ \t]*(?<val>(?:"[^"\r\n]*"|''[^''\r\n]*''|[^\s;&|"''])*)',
                                [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($envHits.Count -gt 0) {
        $envMap = Get-QuoteStateMap $named $Convention
        foreach ($h in $envHits) {
            # Code, or the first character inside a quote that opens in code (`env "GIT_..."`), so an
            # assignment written inside a commit message is not read.
            $hAt = $h.Index
            $inCode = ($envMap[$hAt] -eq [char]'N') -or ($hAt -gt 0 -and '"'''.IndexOf($named[$hAt - 1]) -ge 0 -and
                                                       ($hAt -eq 1 -or $envMap[$hAt - 2] -eq [char]'N'))
            if (-not $inCode) { continue }
            $k = [regex]::Match(($h.Groups['val'].Value -replace '[''"\\`]', ''),
                                'core\.hookspath|core\.worktree|alias\.[\w.-]+|include\.path|includeif\.',
                                [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if ($k.Success) { $envCfg = $h; $envKey = $k.Value; break }
        }
    }
    if ($envCfg) {
        $from = $envCfg.Index + $envCfg.Length
        $withC = [System.Text.StringBuilder]::new()
        $last = 0
        foreach ($g in [regex]::Matches($named, '(?<![\w.-])git(?i:\.exe)?(?=[\s;&|)}''"]|$)', $opts)) {
            if ($g.Index -lt $from) { continue }
            [void]$withC.Append($named, $last, $g.Index + $g.Length - $last).Append(" -c $envKey=")
            $last = $g.Index + $g.Length
        }
        [void]$withC.Append($named, $last, $named.Length - $last)
        $envRead = $withC.ToString()
        if ($envRead -cne $named -and $envRead -cne $Cmd) { $envRead }
    }
    $subst = '\$\(([^()\r\n]*)\)'
    if ($named -notmatch $subst) { return }
    if ($null -eq $namedMap) { $namedMap = Get-QuoteStateMap $named $Convention }
    # A HOISTED INNER INVOCATION: the text before a closed one-line `$(`, cut after its last true
    # separator or line break outside quotes, then the inner command, so it is read where the shell
    # runs it (`echo
    # $(git -C <wt> checkout <b>)`; `cd <p> && echo $(date); git -C <o> log $(git reset --hard)`,
    # where the chdir follower stops at the `$(date)`). Only an inner command holding a word some rule
    # judges is hoisted -- rule 3's verbs, rule 3c's `config` and `-c`, rule 3d's `worktree` -- each
    # distinct string once, at most eight.
    $judged = '(?:^|\s)(?:cherry-pick|checkout|switch|reset|restore|stash|clean|rebase|merge|revert|am|apply|config|worktree|-c|--config-env\S*)(?=\s|$)'
    $hoists = [System.Collections.Generic.List[string]]::new()
    foreach ($sub in [regex]::Matches($named, $subst)) {
        if ($hoists.Count -ge 8) { break }
        if ($namedMap[$sub.Index] -ne [char]'N' -and $namedMap[$sub.Index] -ne [char]'D') { continue }
        $inner = $sub.Groups[1].Value
        if ($inner -cnotmatch $gitInvocation -or $inner -notmatch $judged) { continue }
        $before = $named.Substring(0, $sub.Index)
        $cutAt = 0
        foreach ($cut in [regex]::Matches($before, '(?:;|\|\|?|&&|(?<![<>&])&(?![>&])|\r?\n)')) {
            if ($namedMap[$cut.Index] -eq [char]'N') { $cutAt = $cut.Index + $cut.Length }
        }
        # The `)` is kept only after a judged word, where it stops that word reading as a verb as it
        # did inside the `$( )`; elsewhere it would end a branch name rule 3b reads.
        $close = $(if ($inner -match "$judged\s*\z") { ')' } else { '' })
        $hoist = "$($before.Substring(0, $cutAt)) $inner$close"
        if ($hoist -cne $Cmd -and $hoist -cne $named -and -not $hoists.Contains($hoist)) { $hoists.Add($hoist) }
    }
    $hoists
    $outer = $named
    $map = $namedMap
    for ($i = 0; $i -lt 32; $i++) {
        $next = Edit-UnquotedMatches $outer $map '\$\([^()\r\n]*\)' '_' $plain -InDouble
        if ($next -ceq $outer) { break }
        $outer = $next
        if ($outer -notmatch $subst) { break }
        $map = Get-QuoteStateMap $outer $Convention
    }
    if ($outer -cne $named -and $outer -cne $Cmd) { $outer }
    # The joined reading of that outer text too, so a closed one-line `$( )` elsewhere on the line no
    # longer stops it (review round 4759b9781c). A `${ }`, a backtick span or a heredoc still does.
    $joinedOuter = $(if ($outer -cne $named) { Get-JoinedWordsReading $outer $Convention })
    if ($joinedOuter -and $joinedOuter -cne $Cmd -and $joinedOuter -cne $joined) { $joinedOuter }
}

# The candidate list of one reading: the resolver's own-window answer, read from that invocation's scan
# window alone. Empty where the window cannot be read.
function Get-InvocationCandidates($Reading, [string]$CwdRaw, [switch]$ExplicitFirst, [string]$CarriedGitDir = "",
                                  [switch]$RepositoryOnly) {
    @(Get-GitTargetCandidatesRaw $Reading.Window $Reading.ScanPrefix $CwdRaw -OwnWindow `
          -DashCText $Reading.Window -ExplicitFirst:$ExplicitFirst -CarriedGitDir $CarriedGitDir `
          -RepositoryOnly:$RepositoryOnly)
}

function Get-GitTargetCandidatesRaw([string]$Line, [string]$Prefix, [string]$CwdRaw,
                                   [switch]$AllTargets, [switch]$BaseFallback,
                                   [switch]$ExplicitFirst, [string]$CarriedGitDir = "",
                                   [switch]$RepositoryOnly, [switch]$OwnWindow, [string]$DashCText = "") {
    <#
    UPDATED BY BACKLOG #5643: rule 3d now ALSO calls this with -OwnWindow, on a second reading added
    after its unchanged three-argument call; see that switch below. The paragraph that
    follows describes the three-argument call, which this switch leaves byte-identical.
    UPDATED BY BACKLOG #5642 AND #5655: the ADDED READINGS of rules 3 and 3c call it with -OwnWindow
    too, with the invocation's own scan window as $Line, and rule 3 also with -RepositoryOnly. So the
    "only rule 3c" and "rules 3 and 3d call this with three arguments" lines below describe the first
    readings, not every call.

    THREE OPT-IN SWITCHES, ALL DEFAULT OFF. Rules 3 and 3d call this with three positional arguments
    and are therefore byte-identical to before; only rule 3c opts in. That is deliberate blast-radius
    control: #1065 has already killed two rewrites, and both died the same way -- the replacement turned
    out NARROWER than the regex it displaced, and every place it was narrower became a hole.

    *** THIS DOCSTRING PREVIOUSLY SAID "TWO SWITCHES" AND CLAIMED THAT "each only ADDS candidates, so
    neither can turn a caller's current DENY into an ALLOW". BOTH WERE FALSE AND THE SECOND WAS
    DANGEROUS. *** -ExplicitFirst REORDERS rather than adds, and reordering moves a candidate that used
    to decide out of first place, which turns DENY into ALLOW by construction -- measured at roughly
    fifty rows. The false sentence sat directly above the code that violated it, which is the worst
    place for a wrong claim: a reviewer reads the reassurance instead of the ordering.

    THE STANDING RULE THIS LEAVES BEHIND: a switch is only "additive" if its OFF state is byte-identical
    AND its ON state appends. -ExplicitFirst satisfies the first and not the second, so it is an
    ORDERING switch and is documented as one.

    ``-AllTargets`` -- return EVERY `-C` on the line, in order, instead of the first alone. The pattern is
    the same string and [regex]::Matches is case-SENSITIVE by default, exactly as the `-cmatch` it
    replaces, so it re-reads nothing; it only stops discarding the second and later matches. The FIRST
    element is unchanged, which is what lets rule 3c keep deciding its unresolvable-target refusal on the
    same token it decides it on today.

    ``-BaseFallback`` -- append the cd-or-cwd base LAST, so a `-C` that git rejects does not end the
    question. The append sits INSIDE the `-C` branch, so on a line with no `-C` the candidate list is
    byte-identical with the switch on or off.

    ``-CarriedGitDir`` -- the GIT_DIR an EARLIER STATEMENT OR LINE put in the environment, already
    resolved to a literal by Resolve-CarriedGitDir (BACKLOG #1379 class two). EMPTY IS THE DEFAULT AND
    ITS OFF STATE IS BYTE-IDENTICAL, so rules 3 and 3d see the list they have always seen; only rule 3c
    passes it, the same blast-radius control the three switches above use.

    IT IS AN ORDERING PARAMETER, NOT AN ADDITIVE ONE, and this file's own standing rule says to label it
    as such: a parameter is additive only if its OFF state is byte-identical AND its ON state APPENDS.
    This one INSERTS, ahead of `-C` and the base, because that is where git ranks it -- so it can turn a
    current DENY into an ALLOW, deliberately and in one measured shape (a governed cwd whose write the
    environment sends to an UNGOVERNED repository). Ranking it any lower would leave that refusal naming
    a repository the write never touches.

    ``-RepositoryOnly`` -- return ONLY the repository tokens (the `--git-dir`/`GIT_DIR` values, read
    with single quotes as well as double, and only under -ExplicitFirst; then the carried one), and
    nothing else: no `-C`, no base, no working-tree token (BACKLOG #1869). RULE 3 IS NOW A SECOND
    CALLER OF -ExplicitFirst AND -CarriedGitDir, through this switch only, so the "only rule 3c" lines
    above describe the full-list call and not this one.
    It is a DIFFERENT QUESTION rather than a longer list, which is why it is a separate call and not an
    append: rule 3 asks it only for a HEAD-moving verb, where the REPOSITORY a token names is exactly
    what decides whose HEAD moves. OFF IS BYTE-IDENTICAL, because the switch returns before either
    branch below is reached, so every existing caller sees the list it has always seen.

    ``-OwnWindow`` with ``-DashCText`` -- read `-C` from ONE INVOCATION'S OWN WINDOW instead of the whole
    line, and emit the FOLD of those tokens, the one directory git really stands in, rather than each
    token alone (BACKLOG #5643). Off, the `-C` readers are unchanged by this switch. Rule 3d passes it on
    a second, ADDED reading of each invocation, and keeps its first reading unchanged, so this cannot remove a deny they already made. The caller hands a
    SCAN window (quoted spans blanked) and a SCAN prefix, so a `-C` or a chdir inside a commit message
    or a config value is not read. A window whose `-C` cannot be read -- a value the scan blanked, or a
    quote left in one -- returns NO candidates: an unknown directory is not guessed.
    #>
    $out = @()

    # THE `cd` PREFIX IS COMPUTED FOR BOTH BRANCHES, NOT ONLY THE ELSE (BACKLOG #1085). It used to sit
    # inside the else, so a `-C` value was PREFERRED and the `cd` DISCARDED -- but a real shell resolves a
    # RELATIVE `-C` against the post-`cd` directory, not against the session cwd. From a governed primary,
    #     cd ../Unrelated && git -C . config core.hooksPath /dev/null
    # therefore DENIED and named the primary, while the write landed in the ungoverned ../Unrelated. A deny
    # that names a repository the command does not touch actively misinforms the session reading it.
    #
    # THE FIX IS COMPOSITION, NOT PREFERENCE. The two are not alternatives: `cd` sets the base and a
    # relative `-C` is resolved against it. An ABSOLUTE `-C` ignores the base, which is why the join below
    # is guarded on IsPathRooted rather than applied unconditionally.
    #
    # The bail-outs are unchanged and still guard both branches: `popd` and `cd -` restore an unknown
    # directory, and `(`/`{` mean a subshell whose `cd` does not affect the parent -- in all three the
    # prefix cannot be composed and $cd stays null, which falls back to exactly the old behaviour.
    # THE VERB LIST MATCHES RULE 3c's CHDIR GUARD, and it did not until #1304. The composer knew only
    # `cd` and `pushd`, so a PowerShell chdir verb never resolved its target and the command after it
    # was judged against the SESSION cwd instead. Measured on the shipped gate, with the consequence
    # read back from the governed working tree rather than inferred from a verdict:
    #
    #     Push-Location <governed>; git reset --hard      ALLOWED, and it DESTROYED uncommitted work
    #
    # run from an ungoverned cwd. That is precisely the hijack rule 3 exists to prevent, reached by
    # spelling one verb differently.
    #
    # THE ABSOLUTE AND RELATIVE CASES FAILED DIFFERENTLY, which is why the fix is in the composer rather
    # than at a call site. With an ABSOLUTE governed path `sl` and `Set-Location` already denied --
    # caught downstream by the path itself -- while `Push-Location` did not. With a RELATIVE target every
    # uncomposed verb failed open, because nothing resolved `../../..` against the chdir at all.
    #
    # ADDITIVE BY CONSTRUCTION: composing a chdir can only make a target RESOLVE where it previously did
    # not, so every verdict it changes moves ALLOW to DENY.
    #
    # THE BODY MOVED TO Get-ChdirTargetRaw (BACKLOG #1065) and is byte-identical in behaviour: the two
    # bail-outs, the verb list, the IgnoreCase option and the exactly-one rule are all carried across,
    # and "" is falsy exactly where $null was. It moved because rule 3c needs the same answer for a span
    # this $Prefix is sliced short of, and a second copy is how two spellings of one fact drift apart.
    $cd = Get-ChdirTargetRaw $Prefix

    # git's global `-C <path>`, read CASE-SENSITIVELY. `-match` is case-INsensitive in PowerShell, so
    # git's lowercase `-c name=value` config override was captured as if it were a path -- and being the
    # first match it also shadowed a real `-C` later in the same command.
    $dashCPattern = Get-GitDashCPattern
    $dashCs = @()
    # A CHDIR THE PREFIX HOLDS BUT CANNOT FOLLOW IS AN UNKNOWN DIRECTORY, so the own-window reading
    # answers nothing rather than the cwd (review of BACKLOG #5643). On the scan prefix a quoted target
    # with a space in it is a blanked pair, so `cd "C:/a b" && git worktree remove <x>` fell back to the
    # cwd and resolved a victim against a directory the command does not run in. Rule 3c's $pfxFollowable asks the same question.
    #
    # ONLY WHERE THE ANSWER DEPENDS ON THAT DIRECTORY (round 3): an ABSOLUTE `-C` in the window makes any
    # earlier chdir irrelevant, so `cd <a> && ... && cd <b> && git -C <primary> reset --hard` is still
    # read. A chdir target that kept a quote character (the scan's blanked `''` for a single-quoted
    # target with a space) is unknown too.
    if ($OwnWindow) {
        $winHits = @([regex]::Matches($DashCText, $dashCPattern))
        if ($winHits.Count -ne [regex]::Matches($DashCText, (Get-GitDashCPresencePattern)).Count) { return }
        $dashCs = @($winHits | ForEach-Object { $_.Groups[1].Value })
        # A value the shell would still expand (`${HOME}`, `$(pwd)`, a backtick) is unknown too.
        # Each value must be a literal the shell hands git unchanged: Test-ShellLiteralPath, the validator
        # Get-WindowFoldRaw already uses, which also refuses a UNC path that can stall git (review round
        # cfbde907), a leading `-`, `~`, `%VAR%` and wildcards.
        foreach ($wc in $dashCs) { if (-not (Test-ShellLiteralPath $wc)) { return } }
        $absoluteOwn = @($dashCs | Where-Object { [System.IO.Path]::IsPathRooted($_) }).Count -gt 0
        if (-not $absoluteOwn) {
            if ($cd -match '[''"]') { return }
            # A FOLLOWED chdir must itself be at command position (review round 42728e75).
            # Get-ChdirTargetRaw takes any whitespace-led `cd`, so `echo cd <x>` read as a chdir. With
            # no chdir at command position the shell has not moved, so this ADDED reading drops it
            # and stands in the cwd; the first reading is untouched.
            if ($cd -and $Prefix -notmatch (Get-ChdirAtCommandPattern)) { $cd = "" }
            if (-not $cd -and $Prefix -match (Get-ChdirAtCommandPattern)) { return }
            # Its bail-out list has `popd` but not `Pop-Location`, so `Push-Location <x>; ...;
            # Pop-Location` read as standing in <x>. The directory is unknown; answer nothing.
            if ($cd -and $Prefix -match '(?:^|[;&|(){}])\s*(?:popd|pop-location)(?=[\s;&|(){}]|$)') { return }
        }
    } elseif ($AllTargets) {
        # [regex]::Matches is case-SENSITIVE by default, which is the same reading `-cmatch` gives, so
        # this changes WHICH MATCHES ARE KEPT and nothing about which text matches.
        $dashCs = @([regex]::Matches($Line, $dashCPattern) | ForEach-Object { $_.Groups[1].Value })
    } elseif ($Line -cmatch $dashCPattern) {
        $dashCs = @($Matches[1])
    }
    # COLLECTED SEPARATELY RATHER THAN PUSHED STRAIGHT INTO $out (BACKLOG #1379 class one). These
    # used to land in $out here, ahead of everything, and the caller takes the first candidate git
    # ANSWERS on -- so a `-C` naming any real directory always answered and the `--git-dir` that
    # actually decides the repository was never asked. Ranking them needs both lists in hand, so the
    # assembly moved to the bottom and this branch only gathers.
    $dashCOut = @()
    if ($dashCs.Count -gt 0) {
        # git applies repeated `-C` cumulatively, so an invocation's own window stands in the fold.
        if ($OwnWindow) { $dashCOut = @(Get-DashCFold $cd $dashCs) }
        else { foreach ($dashC in $dashCs) {
            if ($cd -and -not [System.IO.Path]::IsPathRooted($dashC)) {
                # Join, never replace. The result stays RAW and possibly relative (`../Unrelated/.`); the
                # caller roots it with Get-FullPathRaw against the session cwd, which is the same base the
                # shell would use for the `cd` itself, so a relative `cd` composes correctly too.
                $dashCOut += (Join-Path $cd $dashC)
            } else {
                $dashCOut += $dashC
            }
        } }
        $emitBase = [bool]$BaseFallback
    } else {
        $emitBase = $true
    }

    # THE POST-`-C` DIRECTORY, which is what a RELATIVE `--git-dir` resolves against. MEASURED, not
    # reasoned, against real git: `git -C A --git-dir=.git config k v` writes to A's config, and the
    # session cwd has no `.git` at all. Composing a relative `--git-dir` against the `cd` prefix alone
    # -- which is what the promotion below did -- names a repository the command never touches.
    # `-C` options are CUMULATIVE in git, so the effective directory is the fold of them in order over
    # the `cd` base; the last element of the walk is that directory.
    $postC = Get-DashCFold $cd $dashCs

    # ===================================================================================================
    # THE EXPLICITLY NAMED REPOSITORY, COLLECTED SEPARATELY SO IT CAN OUTRANK THE IMPLICIT cwd.
    #
    # THE DEFECT THIS FIXES. These tokens used to be APPENDED AFTER the base, and the caller walks the
    # list taking the first candidate git ANSWERS on. The cwd ALWAYS answers, because it is always a
    # real directory -- so a `--git-dir` naming a different repository could never win, and the token
    # the operator actually TYPED was the one that never decided.
    #
    # ONE ROOT CAUSE, SYMPTOMS IN BOTH DIRECTIONS, which is why the fix is a reorder and not a widening:
    #   FAIL-OPEN   cwd ungoverned, `--git-dir` at the governed repo -> ALLOWED, and the write really
    #               lands in the governed config. Proven by reading the value back, not by verdict.
    #   FALSE DENY  cwd governed, `--git-dir` at an unrelated repo   -> DENIED, naming a repository the
    #               write never touches. That is the BACKLOG #1085 shape.
    # Putting the explicit token first fixes both at once. Neither is reachable by adding candidates.
    #
    # GIT_DIR IS ENUMERATED HERE FOR THE FIRST TIME, and its absence was visible in the asymmetry: the
    # line above it has always matched GIT_WORK_TREE. The pair should have travelled together.
    # ===================================================================================================
    # ONLY --git-dir AND GIT_DIR ARE PROMOTED, AND --work-tree IS DELIBERATELY NOT. That distinction is
    # MEASURED, not reasoned: run from an ungoverned repo with --work-tree naming the GOVERNED one, a
    # `git config` write lands in the UNGOVERNED repo you are standing in; the same shape with --git-dir
    # lands in the governed one. So --work-tree names the TREE and does not decide WHICH REPOSITORY'S
    # CONFIG is written, which is the only question rule 3c asks.
    #
    # PROMOTING IT ANYWAY COST ONE HOLE AND FOUR FALSE DENIES, in both directions at once, which is the
    # signature of ranking a token that does not determine the answer. Those five rows are why the
    # promotion below is a two-token list rather than the four it started as.
    #
    # --work-tree and GIT_WORK_TREE STILL EMIT, unpromoted, exactly where they always did: rule 3 asks
    # about the WORKING TREE, where they are precisely the right token, and this list is shared.
    # ===================================================================================================
    # THE PROMOTED TOKENS GET EVERY TREATMENT THE `-C` BRANCH ABOVE APPLIES. THIS BLOCK IS A PARITY
    # AUDIT, NOT A FEATURE, and it exists because three separate rounds of defects all had one shape:
    # the `-C` branch had already solved the problem and this block did not inherit the solution.
    #
    #   TREATMENT                       `-C` branch      here
    #   read off the blanked scan       (caller-side)    yes, via $ownGitDir gating -ExplicitFirst
    #   every match, not just the first yes              YES, and it was missing -- see LAST-WINS below
    #   compose a `cd` prefix           yes              YES, and it was missing -- see COMPOSE below
    #
    # LAST-WINS, AND IT IS THE OPPOSITE OF THE `-C` BRANCH'S ORDER, DELIBERATELY. Repeated `-C` options
    # are CUMULATIVE in git, so first-to-last is the right walk there. A repeated `--git-dir` is not
    # cumulative: THE LAST ONE WINS, and `-cmatch` keeps the FIRST. So a line naming an ungoverned repo
    # and then the governed one really wrote to the GOVERNED config while this rule read the ungoverned
    # token and allowed it. Reversing the match order makes the candidate git will actually use the
    # first one tried.
    #
    # COMPOSE, NEVER REPLACE -- the same rule the `-C` branch states, and its absence here was the
    # BACKLOG #1085 defect reintroduced on a new path: `cd <governed> && git --git-dir=.git config <key>`
    # writes to the GOVERNED repo while an uncomposed `.git` resolves against the session cwd and misses
    # it entirely. Guarded on IsPathRooted exactly as above, so an absolute token is untouched.
    # ===================================================================================================
    $promoted = @()
    foreach ($pat in @('(?:^|\s)--git-dir[=\s]+"?([^"\s]+)"?', '(?:^|\s)GIT_DIR="?([^"\s]+)"?')) {
        $hits = @([regex]::Matches($Line, $pat) | ForEach-Object { $_.Groups[1].Value })
        [array]::Reverse($hits)
        foreach ($hit in $hits) {
            # $postC, NOT $cd: a relative `--git-dir` resolves against the post-`-C` directory. With no
            # `-C` on the line $postC IS $cd, so a line without one is unchanged.
            $rooted = $(if ($postC -and -not [System.IO.Path]::IsPathRooted($hit)) { Join-Path $postC $hit } else { $hit })
            $promoted += $rooted
            $promoted += (Join-Path $rooted "..")
        }
    }
    # THE CARRIED ENVIRONMENT VALUE, GIVEN EVERY TREATMENT THE PROMOTED TOKENS ABOVE GET (BACKLOG #1379
    # class two). It is a separate list rather than an append to $promoted for one reason, and it is the
    # reason that keeps this from being a hole: $promoted is emitted ONLY under -ExplicitFirst, which
    # rule 3c gates on the disarming invocation carrying its OWN repository token. A carried value is by
    # construction NOT on that invocation, so reusing that switch would promote, alongside it, every
    # `--git-dir` on the line -- including one belonging to an EARLIER command, which the window test
    # exists to exclude. `git --git-dir=<ungoverned> log && $env:GIT_DIR=<governed>; git config <key> v`
    # would then be decided by the earlier command's token and ALLOW a live disarm.
    #
    # COMPOSE, NEVER REPLACE, and against $postC rather than $cd for the same reason the block above
    # gives: git reads a relative GIT_DIR against the directory it is standing in, which is the fold of
    # every `-C` over the `cd` base.
    $carried = @()
    if ($CarriedGitDir) {
        $rooted = $(if ($postC -and -not [System.IO.Path]::IsPathRooted($CarriedGitDir)) { Join-Path $postC $CarriedGitDir } else { $CarriedGitDir })
        $carried += $rooted
        $carried += (Join-Path $rooted "..")
    }

    # BEFORE $explicit, and before either branch, so the switch's OFF state cannot reach it. $promoted
    # rides on -ExplicitFirst here exactly as it does below: that switch is the caller's answer to "does
    # THIS invocation carry its own repository token", and without it a `--git-dir` belonging to an
    # earlier command on the line would decide. $carried needs no such gate, for the reason the else
    # branch below gives.
    #
    # SINGLE QUOTES ARE READ HERE AND NOT IN $promoted ABOVE. The shared patterns strip double quotes
    # only, so `--git-dir='<governed>/.git'` resolved to a path with quote characters in it, named
    # nothing, and a HEAD move through it was allowed. Widening the shared patterns would also move
    # rule 3c's verdicts, in both directions, so the quote-tolerant read is confined to this switch,
    # whose every consequence is a new DENY.
    if ($RepositoryOnly) {
        $repo = @()
        if ($ExplicitFirst) {
            foreach ($pat in @('(?:^|\s)--git-dir[=\s]+["'']?([^"''\s]+)["'']?', '(?:^|\s)GIT_DIR=["'']?([^"''\s]+)["'']?')) {
                $hits = @([regex]::Matches($Line, $pat) | ForEach-Object { $_.Groups[1].Value })
                [array]::Reverse($hits)
                foreach ($hit in $hits) {
                    $rooted = $(if ($postC -and -not [System.IO.Path]::IsPathRooted($hit)) { Join-Path $postC $hit } else { $hit })
                    $repo += $rooted
                    $repo += (Join-Path $rooted "..")
                }
            }
        }
        $repo += $carried
        return @($repo | Where-Object { $_ })
    }

    $explicit = @()
    if ($Line -cmatch '(?:^|\s)--work-tree[=\s]+"?([^"\s]+)"?') { $explicit += $Matches[1]; $explicit += $CwdRaw }
    if ($Line -cmatch '(?:^|\s)GIT_WORK_TREE="?([^"\s]+)"?')    { $explicit += $Matches[1]; $explicit += $CwdRaw }

    # THE SWITCH IS OPT-IN AND DEFAULT-OFF, so rules 3 and 3d keep the exact list they had: the `-C`
    # candidates, then the base, then the explicit WORKING-TREE tokens. Only rule 3c opts in. Same
    # blast-radius control as -AllTargets, and for the same reason: two earlier attempts at this rule
    # were rejected for changing behaviour a caller did not ask for.
    #
    # *** THIS PARAGRAPH PREVIOUSLY ENDED "with GIT_DIR appended at the end where -- being behind the
    # base -- it cannot change any verdict they reach". BOTH HALVES WERE FALSE. *** It is not appended
    # for those callers at all, and while it was, it DID change a verdict: rule 3 iterates the WHOLE
    # candidate list rather than stopping at the first answer, so `GIT_DIR=<governed> git clean -fd`
    # flipped from ALLOW to DENY -- a false deny naming a tree the command does not touch. The `else`
    # branch below carries the correction; this sentence lagged behind it.
    #
    # SAY "RULE 3", NOT "RULES 3 AND 3d", AND THE DIFFERENCE IS MEASURABLE. Rule 3d consumes $where[0]
    # ALONE and its own comment says so, and the append put $promoted LAST behind a base that always
    # emits for that caller -- so the promoted token could never reach slot 0 and no 3d verdict ever
    # moved. Naming both rules where only one flips teaches the next reader that 3d is order-blind
    # when it is strictly first-candidate, which is the wrong-mechanism-inside-the-reassurance shape
    # this paragraph is here to retire. The OPT-IN still covers both, because the list they are handed
    # must stay byte-identical either way; only the flipped verdict is rule 3's alone.
    #
    # WHERE IT SAT IS THE WHOLE LESSON, and this file already states it once about a different claim:
    # a wrong reassurance directly above the branch it describes is the worst place for one, because a
    # reviewer reads the reassurance instead of the ordering. Left quoted rather than deleted, so the
    # next reader can tell a corrected claim from one nobody ever made.
    if ($ExplicitFirst) {
        # PROMOTED FIRST, AHEAD OF `-C` (BACKLOG #1379 class one). `--git-dir` DECIDES which repository
        # is written, regardless of where it sits relative to `-C` -- measured against real git twice,
        # reading the value back rather than trusting a verdict:
        #     git -C A --git-dir=B/.git config k v   -> lands in B
        #     git -C A --git-dir=.git   config k v   -> lands in A
        # ONE ROOT CAUSE, SYMPTOMS IN BOTH DIRECTIONS, which is why this is a reorder and not a
        # widening -- the same shape as the base-versus-explicit defect this block already documents:
        #   FAIL-OPEN   ungoverned `-C`, governed `--git-dir` -> ALLOWED, and the write really lands
        #               in the governed shared config.
        #   FALSE DENY  governed `-C`, ungoverned `--git-dir` -> DENIED, naming a repository the write
        #               never touches. Both were live; a fix that only added denials would close the
        #               first and deepen the second.
        # `-C` STILL EMITS, behind the promoted tokens, because with no `--git-dir` on the line it is
        # the right answer and $promoted is empty -- so such a line is byte-identical to before.
        #
        # THE CARRIED VALUE SITS BEHIND $promoted, and that order is git's: a `--git-dir` written on the
        # command line OVERRIDES the environment, and so does the `GIT_DIR=<x> git ...` prefix form.
        # Putting it first would let a stale earlier `export` outrank the token the operator typed on
        # the invocation itself.
        $out += $promoted
        $out += $carried
        $out += $dashCOut
        if ($emitBase) { $out += $(if ($cd) { $cd } else { $CwdRaw }) }
        $out += $explicit
    } else {
        # $promoted IS NOT EMITTED AT ALL HERE, and that is the correction. Appending it "behind the
        # base, where it cannot win" was wrong: rules 3 and 3d walk the whole list, so GIT_DIR reached
        # callers that never opted in and turned `GIT_DIR=<governed> git clean -fd` from ALLOW into
        # DENY. Byte-identical to the pre-change list is the only safe meaning of opt-in.
        # The `-C` candidates lead here exactly as they always did -- #1379's reorder is opt-in too,
        # for the same blast-radius reason, so rules 3 and 3d see the list they saw before.
        #
        # $carried STILL LEADS, and it has to. The environment configures THIS invocation no matter what
        # the invocation itself carries, so gating it on -ExplicitFirst would make the fix apply only
        # where a redundant on-line token was already present. It is EMPTY for every caller that does
        # not pass it, so rules 3 and 3d are still byte-identical here.
        $out += $carried
        $out += $dashCOut
        if ($emitBase) { $out += $(if ($cd) { $cd } else { $CwdRaw }) }
        $out += $explicit
    }
    $out | Where-Object { $_ }
}

# THE ESCAPE TABLE LIVES HERE AND ONLY HERE (BACKLOG #1229 residual, fifth round). `[char]0` means
# this host escapes nothing.
#
# TWO PLACES NEED THIS FACT -- the span scanner below, and the interpreter-argument EXTRACTION regex
# in Get-ScannableSegments -- AND THE THIRD ROUND WAS A MEASURED FAIL-OPEN CAUSED BY EXACTLY THOSE
# TWO DISAGREEING about where an argument ends. That round fixed the disagreement and left the
# structural condition intact: the character was still spelled twice, once as a `[char]` and once
# inside a hand-written regex. Spelling it twice re-creates the defect even while the current values
# happen to agree, and no test can see the gap, because a source-text assertion pins each spelling
# separately. So a sixth host is added HERE, and the extraction regex is DERIVED from this.
#
# WHAT AN UNMEASURED HOST GETS, and why it is not a guess: nothing. `cmd` escapes with `^`, which
# nobody has measured here, so it falls to the default rather than borrowing a neighbour's rule.
# Both regressions in this function's history came from applying one host's escape to another
# host's text.
function Get-EscapeChar([string]$Convention) {
    switch ($Convention) {
        'posix' { [char]0x5C }   # backslash: sh, bash, dash, zsh
        'pwsh' { [char]0x60 }    # backtick: PowerShell's own escape
        default { [char]0 }      # cmd, none, and any tool name not recognised
    }
}

# THE TEXT AFTER THE OUTER HOST HAS FINISHED WITH IT (BACKLOG #1229 residual, SIXTH round).
#
# An interpreter argument is extracted from the OUTER line, so it arrives in the OUTER host's
# ENCODING -- its escapes are still spelled out, because the outer host has not run yet. The inner
# interpreter never sees them: by the time it is handed the argument, the outer host has consumed
# them. This turns that text into what the interpreter actually receives.
#
# ESCAPED QUOTES ONLY, AND THE NARROWNESS IS MEASURED RATHER THAN CAUTIOUS. Stripping EVERY escape
# is what an escape rule reads like, and it is wrong on the host that matters most here: inside a
# double-quoted word `sh` honours the backslash before `$` `` ` `` `"` `\` and newline and NOWHERE
# ELSE, so a Windows path keeps its separators. MEASURED with `printf '%s'` over a double-quoted
# `D:\Work\x`, which prints back unchanged. A blanket strip turned that into `D:Workx`, which stops
# resolving to the repository it names, so the view built to SEE a gated command lost its target.
# The escaped QUOTE is the whole of the defect this exists for, on both conventions.
#
# READS THE SAME TABLE AS EVERYTHING ELSE, for the reason stated above it: a second spelling of the
# escape character is what round 3 was.
function Remove-EscapeChars([string]$s, [string]$Convention) {
    $esc = Get-EscapeChar $Convention
    if ($esc -eq [char]0) { return $s }
    $out = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $s.Length; $i++) {
        $nxt = $(if ($i + 1 -lt $s.Length) { $s[$i + 1] } else { [char]0 })
        if ($s[$i] -eq $esc -and ($nxt -eq '"' -or $nxt -eq "'")) { [void]$out.Append($nxt); $i++ }
        else { [void]$out.Append($s[$i]) }
    }
    $out.ToString()
}

# `cmd /c "<string>"` RUNS `<string>`, and the quotes are cmd's, not the command's. This is cmd.exe's
# own documented rule ("cmd /?", the /C and /K quote logic): where the first character is a quote,
# cmd strips that quote and the LAST quote on the line, then executes what is left. Its other arm --
# quotes PRESERVED when the quoted text names an executable file -- is a filesystem question this
# hook cannot answer, and getting it wrong here only makes MORE text visible, never less.
function Remove-CmdWrapperQuotes([string]$s) {
    $t = $s.TrimStart()
    if (-not $t.StartsWith('"')) { return $s }
    $last = $t.LastIndexOf('"')
    if ($last -le 0) { return $s }
    $t.Substring(1, $last - 1) + $t.Substring($last + 1)
}

# Decide from the COMMAND, never from prose inside it -- but "prose" and "code" are not the same as
# "quoted" and "unquoted", and conflating them was a measured regression.
#
# Three false positives came from scanning the raw string: a two-line command whose second line read
# `echo about to merge stuff` denied with verb=merge; `echo "git checkout main"` denied; and
function Remove-QuotedSpans([string]$s, [string]$Convention = 'none',
                            [System.Collections.Generic.List[int]]$Map = $null) {
    <#
    ``$Convention`` -- WHICH CHARACTER ESCAPES A QUOTE ON THIS HOST? `posix` means the BACKSLASH (sh,
    bash, dash, zsh); `pwsh` means the BACKTICK, which is PowerShell's own escape; anything else --
    `cmd`, `none`, an unrecognised tool name -- means NOTHING is treated as an escape.

    THIS PARAMETER EXISTS BECAUSE A SINGLE ESCAPE RULE RE-CREATED #1229's OWN DEFECT ON THE OTHER HOST,
    TWICE, ONCE IN EACH DIRECTION. Both are recorded because each one refutes the obvious reading of
    the other.

    ROUND 2 -- HONOURING THE BACKSLASH EVERYWHERE. The first version of this fix honoured it
    unconditionally, which is correct POSIX -- but this file scans BOTH tool names through ONE matcher,
    so on a PowerShell payload the scan held a span open that PowerShell had already closed, straddled
    the live command between it and a later quote, and blanked it. MEASURED, both tool names:

        Write-Output "C:\Temp\" ; git -C <governed> reset --hard ; Write-Output "x"     ALLOW
        ... same line with ONE FEWER backslash (control)                                DENY
        ... same line with TWO backslashes (even count)                                 DENY

    An ODD count before the closer was the trigger.

    ROUND 5 -- REFUSING THE HOST'S OWN ESCAPE. Round 2 left `pwsh` with NO escape at all, on the
    reasoning quoted below, and that reasoning is WRONG AS A GENERAL CLAIM. It is corrected here rather
    than deleted, because it is the sentence the next reader would act on:

        "Honouring the escape makes spans LONGER, so it BLANKS MORE and can hide a command -- fail
         OPEN. Refusing it makes spans shorter, leaving more text visible to the rules -- fail CLOSED."

    THAT IS TRUE OF SPAN LENGTH AND FALSE OF SPAN POSITION. Refusing an escape the host really honours
    does not just shorten the first span -- it SHIFTS every pairing after it, and the shifted pair
    straddles the live command. Which is #1229's own mechanism, arriving through the door built to
    keep it out. MEASURED on the PowerShell tool with a payload that COMPUTES (`111*3` -> 333, so an
    echo-back cannot be mistaken for a run):

        Write-Output "a`"b" ; git -C <governed> reset --hard ; Write-Output "c`"d"   333 printed: RAN
          on the round-2 scanner                                                     ALLOW  fail-open
        ... same shape with the DOUBLED-quote escape ("") instead     (control)      333 printed: DENY
        ... same shape with no escape at all                          (control)      333 printed: DENY
        ... the IDENTICAL characters under the Bash tool              (control)   unexpected EOF: INERT

    So the rule is not "opt in to escapes when it is safe". It is: MODEL THE HOST YOU WERE GIVEN. A
    scanner that agrees with the shell has no straddle by construction, in either direction.

    THE DEFAULT IS STILL THE CONSERVATIVE ONE AND STILL 'none'. An unknown host gets no escape rule,
    because guessing one is how both rounds above happened; and `cmd` keeps 'none' deliberately, since
    cmd.exe's escape is `^` and nobody has measured it here. Only a host whose escape was measured
    opts in.

    NOT MODELLED, STATED SO NO STRONGER CLAIM IS INFERRED: PowerShell's OTHER escape, the doubled quote
    `""`. Naive pairing already covers the same extent for it -- it closes at the first of the pair and
    reopens at the second, leaving no gap for live code -- so it needs no rule here, and the extraction
    regex below is left equally blind to it so the two cannot disagree (see round 3).
    #>

    <#
    Blank every quoted span in ONE LEFT-TO-RIGHT PASS, so the quote that OPENS FIRST owns the span and
    the other quote character is an ordinary literal inside it -- which is what a POSIX shell does.

    THIS REPLACES TWO SEQUENTIAL REGEXES AND THE ORDER WAS A LIVE FAIL-OPEN (BACKLOG #1229):
        $s = $s -replace '"[^"]*"', '""'    # double quotes blanked FIRST
        $s = $s -replace "'[^']*'", "''"
    Inside a SINGLE-quoted shell word a `"` is a literal, so a command like
        echo 'say "hi' ; <a gated git command> ; echo 'bye" now'
    hands the shell two harmless arguments and leaves the middle LIVE. The double-quote pass pairs
    those two literal quotes ACROSS the live command and deletes it, so no rule ever sees it -> ALLOW.

    THE ASYMMETRY IS THE PROOF, and it is why the defect is invisible from one side: the inverted
    shape (a stray apostrophe inside double-quoted words) still DENIES, because the double-quote pass
    runs first and consumes those spans before the single-quote pass can straddle. The cause is the
    blanking ORDER, not any command classifier -- a fix aimed at the classifiers would not touch it.
    Two independent regexes cannot express "whichever opened first wins", which is why this is a scan.

    AN UNTERMINATED QUOTE IS DELIBERATELY NOT BLANKED, and that preserves the old behaviour rather
    than changing it. `'[^']*'` requires a closing quote, so an unpaired one never matched and the
    text stayed VISIBLE to the rules -- which fails CLOSED. A scanner that swallowed everything after
    a lone quote would fail OPEN, turning one stray character into a total bypass, so on reaching the
    end still inside a quote this emits the original text from the opener onward.
    #>
    # HOISTED OUT OF THE PER-CHARACTER LOOP, both of them. `$esc` is one table lookup and `$hasEsc`
    # is one comparison; inside the loop each would be paid per character of every scanned line, on a
    # hook that runs on every tool call.
    $esc = Get-EscapeChar $Convention
    $hasEsc = $esc -ne [char]0
    # $Map, WHEN GIVEN, RECEIVES THE RAW INDEX OF EVERY CHARACTER APPENDED, in order (BACKLOG #5643).
    # It is how a rule that found something on the SCAN string reads the RAW text at the same place,
    # since this function does not preserve length. Off by default, and the output is the same either
    # way: every recording line below sits beside an Append and changes nothing it appends.
    $mapOn = $null -ne $Map

    $out = [System.Text.StringBuilder]::new()
    $quote = [char]0
    $openAt = -1
    for ($i = 0; $i -lt $s.Length; $i++) {
        $ch = $s[$i]
        if ($quote -eq [char]0) {
            # AN ESCAPED QUOTE OUTSIDE A SPAN IS A LITERAL AND OPENS NOTHING (BACKLOG #1229
            # residual). `\"` in sh, and `` `" `` in PowerShell, are ordinary characters, so the
            # command around them RUNS -- but this scan treated one as an opener, paired it with the
            # next escaped quote, and blanked the live command between them. Same straddle as the
            # two-regex defect above, one character class over, and RULE-AGNOSTIC: it disarms whatever
            # rule sits behind it, so it hid `reset --hard` and not only `checkout`.
            if ($hasEsc -and $ch -eq $esc -and $i + 1 -lt $s.Length) {
                if ($mapOn) { $Map.Add($i); $Map.Add($i + 1) }
                [void]$out.Append($ch); [void]$out.Append($s[$i + 1]); $i++
            }
            elseif ($ch -eq '"' -or $ch -eq "'") { $quote = $ch; $openAt = $i }
            else { if ($mapOn) { $Map.Add($i) }; [void]$out.Append($ch) }
        }
        elseif ($hasEsc -and $quote -eq '"' -and $ch -eq $esc -and $i + 1 -lt $s.Length) {
            # Inside a DOUBLE-quoted span the escape character escapes the next one, so the quote after
            # it does not close the span. DELIBERATELY NOT APPLIED INSIDE A SINGLE-QUOTED SPAN, ON BOTH
            # HOSTS AND FOR THE SAME REASON: sh gives the backslash no special meaning there, and a
            # PowerShell single-quoted string is fully literal too. MEASURED on pwsh 7.6.4 --
            # `Write-Output 'a`' ; 111*3 ; Write-Output 'b`'` prints 333, so the middle RUNS and the
            # span really does close at that apostrophe. Treating the two alike would swallow the rest
            # of the line from a trailing escape -- fail-open, the direction this function exists to
            # avoid.
            $i++
        }
        elseif ($ch -eq $quote) {
            # A QUOTED PROGRAM PATH KEEPS ITS GIT TOKEN, DECIDED HERE RATHER THAN IN A PRE-PASS
            # (BACKLOG #1229 residual). This used to be two regexes run BEFORE this scan, double quotes
            # first -- which is the same ordered-pair shape the scan replaced, so it straddled the same
            # way: `"` ... `/git"` paired ACROSS a live command and collapsed it to a bare `git`,
            # stripping the verb and its arguments so no rule matched. Deciding it on a span this scan
            # already OWNS means it cannot pair across anything.
            #
            # CASE-SENSITIVE, AND THE CASE-INSENSITIVE VERSION IS A RETRACTION RATHER THAN AN
            # OVERSIGHT (owner ruling 2026-08-21). This site briefly used `-match` plus
            # `.ToLowerInvariant()`, on the reasoning that `GIT.EXE` is a real Windows spelling the
            # case-SENSITIVE rules downstream would otherwise skip, so canonicalising was the
            # fail-CLOSED direction. That reasoning is sound in isolation and was withdrawn on
            # measurement, because this emit does not only ever see programs:
            #
            #     "<...>\Git\bin\GIT.EXE" -C <governed> reset --hard    a PROGRAM. Should deny.
            #     cp -r "/c/backups/Git" restore                        a PATH. Must not deny.
            #
            # A case-insensitive match cannot tell those apart -- both end in separator-then-`Git` --
            # so canonicalising minted a `git` token for the second and the next ordinary word became
            # its verb. MEASURED: 12 shapes DENY here and ALLOW on `origin/main` (`cp`, `mv`, `ls`,
            # `rsync`, `find -exec`, `7z`, `echo`, `python --src`, `Copy-Item`, `Move-Item`), against
            # ZERO fail-opens gained. Twelve daily false denies on the guard itself is what buys a
            # gate disabled wholesale, which is the failure this file's own preamble names.
            #
            # WHAT THIS DELIBERATELY DOES NOT FIX, stated because a one-sided note reads as a clean
            # win: the quoted `GIT.EXE`-as-PROGRAM spelling stays ALLOW. That is NOT a regression --
            # `origin/main` allows it today, measured -- it is a pre-existing hole this change
            # declines to close, because the only remedy tried costs the twelve above. Closing it
            # needs a POSITION test (is this span a program or an argument). That was built, and
            # measured to open `cmd /c "<git.exe>"` and PowerShell dot-source as NEW fail-opens that
            # main denies, so it was reverted. Do NOT re-add the lowercase emit without that
            # discriminator, and do not add the discriminator without re-measuring those two.
            $span = $s.Substring($openAt + 1, $i - $openAt - 1)
            # BACKLOG #1069: A QUOTED SPAN HOLDING ONE BARE WORD IS UNMASKED, because quoting an argument
            # is ORDINARY and blanking it erased the disarm key before rule 3c ever ran. Measured on the
            # shipped gate, all ALLOW where the unquoted spelling DENIES:
            #     git -c "core.hooksPath=/dev/null" commit -m x
            #     git config 'core.hooksPath' '/dev/null'
            #     git config --add "core.hooksPath" /dev/null
            #
            # WHY NOT MATCH THE RAW TEXT INSTEAD: a commit message quoting the rule's own name would then
            # refuse, and this workstream writes such messages constantly. The discriminator is WHITESPACE
            # -- prose has it and stays masked; a config key does not and becomes visible.
            #
            # DELIBERATELY NOT LENGTH-PRESERVING, against this item's own prose. That rationale is "the same
            # offsets read paths back out of the raw text afterwards", and NO RULE DOES THAT: every path
            # site re-runs [regex]::Match($seg.Raw, ...) and computes offsets inside Raw from scratch.
            # Length-preserving masking would change what every other rule sees for zero benefit, and
            # widening scope is exactly how the earlier attempt at this item acquired five new fail-opens.
            #
            # ONE SPELLING STAYS OPEN BY DESIGN: a quoted MULTI-WORD value such as
            # -c 'alias.ci=commit --no-verify'. Its value contains a space, so quoting is its only writable
            # spelling and this carve-out cannot reach it without re-admitting the prose false-deny. Pinned
            # as an ALLOW test so a later change cannot close it silently or claim it was never there.
            if ($span.Length -gt 0 -and $span -cnotmatch '[\s''"$(){};&|`]') {
                if ($mapOn) { for ($k = $openAt + 1; $k -lt $i; $k++) { $Map.Add($k) } }
                [void]$out.Append($span)
            }
            elseif ($span -cmatch '[\\/](git(?:\.exe)?)$') {
                if ($mapOn) { for ($k = $i - $Matches[1].Length; $k -lt $i; $k++) { $Map.Add($k) } }
                [void]$out.Append($Matches[1])
            }
            else {
                # Emit the blanked pair only on a CLOSED span, matching what the regexes produced.
                if ($mapOn) { $Map.Add($openAt); $Map.Add($i) }
                [void]$out.Append($quote); [void]$out.Append($quote)
            }
            $quote = [char]0; $openAt = -1
        }
    }
    if ($quote -ne [char]0) {
        if ($mapOn) { for ($k = $openAt; $k -lt $s.Length; $k++) { $Map.Add($k) } }
        [void]$out.Append($s.Substring($openAt))
    }
    $out.ToString()
}

# `git commit -m "chore: clean up dead code"` denied on `clean`. Blanking every quoted span fixed those --
# and broke something worse. The argument of an interpreter flag (`pwsh -Command "..."`, `bash -c "..."`,
# `cmd /c "..."`) is quoted, but it is CODE THAT RUNS: blanking it made `pwsh -Command "git reset --hard"`
# in the primary ALLOW where it had always denied, across rules 3 AND 3b. That is precisely the
# route-around the rule-3 deny text warns against, spelled in this repo's own house idiom.
#
# So an interpreter argument is not blanked, it is RECURSED INTO: its contents come back as an extra
# scan line, judged on its own terms. Everything else quoted stays inert.
#
# Each entry carries BOTH forms. Scan is for deciding whether a git verb is present; Raw is for parsing
# PATHS out of the same line, since the blanking that stops a commit message supplying a verb would also
# erase the path.
function Get-FlagOwner([string]$Left) {
    <#
    WHICH PROGRAM OWNS THE FLAG THAT WAS JUST MATCHED, and does it EXECUTE its argument?
    (BACKLOG #1229 residual, fourth round.) Returns 'posix', 'pwsh', 'cmd' or 'none' -- the name of an
    ESCAPE CONVENTION, which is what the caller actually needs, not a family label.

    THE WINDOWS FAMILY IS SPLIT AND THAT IS NOT COSMETIC (residual, fifth round). This returned a
    single 'win' for pwsh, powershell, cmd and wsl, which was harmless while 'win' meant "no escapes"
    -- and stopped being harmless the moment PowerShell got its backtick rule, because cmd.exe escapes
    with `^` and nobody has measured it here. Folding cmd in with pwsh would have handed it an escape
    it does not have, which lengthens spans and hides commands: a fail-open, manufactured by tidiness.
    `cmd` therefore keeps the reading it has today, byte for byte.

    THE FLAG SHAPE IS NOT THE QUESTION, AND IT IS BARELY CORRELATED WITH THE ANSWER. `$shFlag` is
    `-[a-z]*c` under (?i), which matches `-C`, `-ic`, `-rc`, `-static`, `-sync`, `-exec` -- and
    `$cmdExeFlag` walks an ordinary POSIX path one component at a time. Enumerated over a hand-built
    axis of 33 non-interpreter invocations, 28 matched; over 36 real interpreter invocations, 18 did
    not. Two consequences, and this function is the answer to the first:

      1. A NON-INTERPRETER'S ARGUMENT WAS SCANNED AS CODE. `grep -c 'git reset --hard' history.log`
         -- an ordinary search of a log -- DENIED. So did `rg -c`, `ag -c`, `curl -c`, `sort -c`,
         `uniq -c`, `wc -c`, `cut -c`, `head -c`, `tail -c`, `ls -c`, `tar -c`, `gzip -c`, `md5sum -c`,
         `cmp -c`, `diff -c`, `rsync -c`, `gcc -static` and `make -C`. None of them executes its
         argument: driven on the real binaries with a payload that COMPUTES (`expr 111 \* 3` -> 333,
         so an echo-back cannot be mistaken for a run), every one left no marker, while `bash -c`,
         `sh -c` and `python -c` all printed 333.
      2. THE SPELLINGS IT MISSES STAY MISSED. `perl -e`, `node -e`, `ruby -e`, `awk`, `eval` and
         `ssh host CMD` never match the flag pattern at all, so their payload is blanked as inert data.
         Pre-existing, unchanged here, and NOT closed by this function -- it is asked only about flags
         the matcher already found.

    WHY AN ALLOWLIST, WHEN THIS FILE'S OWN DOCTRINE PREFERS A GENERATING RULE. There is no syntactic
    property separating `cp` from `sudo`, or `ls /usr/src/c` from `cmd /usr/src/c`; program identity is
    the only discriminator, and identity cannot be generated. Read both sets as "AT LEAST these"
    (CLAUDE.md section 11), and see the disclosed cost in the caller.

    THE SCAN IS BOUNDED AND IT CONTINUES LEFT. Bounding it at the last command separator is what stops
    a program named before a `;` or a pipe from voting on this flag, and continuing left past bare
    words is what keeps `su someone -c`, `docker run --rm img sh -c` and `cmd /d /Q/C` classified --
    each has a non-interpreter word between the interpreter and its flag.

    THAT IS WHY THE $cmdExeFlag NOTE ABOVE IS CORRECTED RATHER THAN CITED. It listed five shapes that
    defeated five earlier program-token candidates: `echo hi;cmd /k`, `(cmd /mnt/c`, `cmd /d /Q/C`, an
    ALIAS, and a RENAMED copy of cmd.exe. The first three break ADJACENCY -- every one of those
    candidates asked whether the token IMMEDIATELY LEFT of the switch run was a cmd spelling -- and all
    three were measured to DENY under this scan, which is a different instrument. The last two break
    IDENTITY, and this function does not close them: an unknown name gets no recursion, which is the
    disclosed cost recorded at the caller. Four of five, not five of five.
    #>
    # Both PowerShell hosts take their code under `/c` as well as `-Command`, so a cmd-family FLAG
    # match still belongs to them -- which is why the flag shape cannot decide the convention and the
    # PROGRAM NAME has to.
    $pwshSet = @('pwsh', 'powershell')
    # Kept apart from the two above, with no escape rule of its own. See the docstring.
    $cmdSet = @('cmd', 'wsl')
    # Anything that runs the string it is handed. `find` is NOT optional: `-exec` ends in `c`, so the
    # matcher reaches it, and `find . -name x -exec '<gated>' \;` really executes -- dropping find from
    # this list was measured to regress it from DENY to ALLOW.
    $posixSet = @(
        'sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'mksh', 'busybox', 'fish', 'csh', 'tcsh',
        'env', 'nohup', 'timeout', 'xargs', 'nice', 'ionice', 'setsid', 'stdbuf', 'script',
        'flock', 'watch', 'parallel', 'su', 'runuser', 'chroot', 'ssh', 'find', 'command', 'eval',
        'python', 'python3', 'py', 'perl', 'ruby', 'node', 'nodejs', 'php', 'lua', 'tclsh',
        'awk', 'gawk', 'mawk', 'deno', 'bun', 'osascript', 'rscript', 'julia'
    )
    $seg = $Left -replace '(?s).*[;&|()`]', ''
    # WRAPPED IN @() AND THAT IS LOAD-BEARING. On a single-token left context [regex]::Split returns a
    # SCALAR string, so indexing it yields a [char], .StartsWith throws, every owner comes back 'none'
    # and the caller then refuses ALL recursion -- including `bash -c`. That is a silent, total
    # fail-open, and a prototype hit it. Quote characters are delimiters for the same class of reason:
    # without them the inner `-c` of `bash -c 'bash -c "<gated>"'` reads its program as `'bash`.
    $toks = @([regex]::Split($seg, '[\s"'']+') | Where-Object { $_ })
    for ($k = $toks.Count - 1; $k -ge 0; $k--) {
        $t = $toks[$k]
        if ($t.StartsWith('-')) { continue }                    # an option, not a program
        # A SINGLE-COMPONENT slash token is a cmd switch (`/d`, `/Q`) and is skipped. A MULTI-component
        # one is a POSIX path and IS a program -- `/usr/bin/bash -c` must still classify, so this
        # cannot be a blanket "starts with a slash" skip.
        if ($t -match '^/[^/]*$') { continue }
        if ($t -match '^[A-Za-z_][A-Za-z0-9_]*=') { continue }  # FOO=1, an assignment prefix
        # Casefolded ONCE. Splitting the Windows family in two added a third membership test, and
        # each one used to re-lowercase the name -- an allocation per token, per leftward scan.
        $name = (($t -split '[\\/]')[-1] -replace '(?i)\.exe$', '').ToLowerInvariant()
        if ($pwshSet -contains $name) { return 'pwsh' }
        if ($cmdSet -contains $name) { return 'cmd' }
        if ($posixSet -contains $name) { return 'posix' }
    }
    'none'
}

# WHICH ESCAPE CONVENTION DOES THE TOOL'S OWN COMMAND LINE USE (BACKLOG #1229 residual, fifth round).
# The tool name is the only evidence available about the outer line, and it is good evidence: the Bash
# tool's line really is sh, and the PowerShell tool's really is PowerShell. An unrecognised name gets
# 'none', which escapes nothing -- see Remove-QuotedSpans on why guessing is the expensive move.
function Get-HostConvention([string]$ToolName) {
    switch ($ToolName) {
        'Bash' { 'posix' }
        'PowerShell' { 'pwsh' }
        default { 'none' }
    }
}

# WHERE A COMMAND SUBSTITUTION ENDS, or -1 if it does not end on its own line (BACKLOG #1429).
# $At is the `$` of `$(`, or on posix a backtick. Inside `$( ... )` quoting starts afresh: a quoted
# word is skipped whole, a double-quoted one may hold another substitution, and parentheses count.
# Nothing here reads past the line, so the cost is bounded by the line, and the nesting is capped
# because this runs inside a hook with a timeout; either limit returns -1, which only makes the
# caller fall back to the per-line reading.
function Find-SubstitutionEnd([string]$Text, [int]$At, [string]$Convention, [int]$LineEnd = -1,
                              [int]$Depth = 0) {
    if ($Depth -gt 16) { return -1 }
    $n = $Text.Length
    if ($LineEnd -lt 0) { $LineEnd = $Text.IndexOf("`n", $At); if ($LineEnd -lt 0) { $LineEnd = $n } }
    $esc = Get-EscapeChar $Convention
    if ($Text[$At] -eq '`') {
        for ($j = $At + 1; $j -lt $LineEnd; $j++) {
            if ($Text[$j] -eq '\') { $j++; continue }
            if ($Text[$j] -eq '`') { return $j + 1 }
        }
        return -1
    }
    $parens = 0
    $j = $At + 1
    while ($j -lt $LineEnd) {
        $c = $Text[$j]
        if ($c -eq $esc) { $j += 2; continue }
        if ($c -eq "'") {
            $e = $Text.IndexOf("'", $j + 1, $LineEnd - $j - 1)
            if ($e -lt 0) { return -1 }
            $j = $e + 1; continue
        }
        if ($c -eq '"') {
            $j++
            while ($j -lt $LineEnd -and $Text[$j] -ne '"') {
                if ($Text[$j] -eq $esc) { $j += 2; continue }
                if ($Text[$j] -eq '$' -and $j + 1 -lt $LineEnd -and $Text[$j + 1] -eq '(') {
                    $j = Find-SubstitutionEnd $Text $j $Convention $LineEnd ($Depth + 1)
                    if ($j -lt 0) { return -1 }
                    continue
                }
                $j++
            }
            if ($j -ge $LineEnd) { return -1 }
            $j++; continue
        }
        if ($c -eq '(') { $parens++ }
        elseif ($c -eq ')') { $parens--; if ($parens -eq 0) { return $j + 1 } }
        $j++
    }
    -1
}

# IS EVERY PROGRAM ON A HEREDOC'S OPENING LINE ONE THAT CANNOT RUN THE BODY? (BACKLOG #1072)
#
# Asked of the RAW text of the logical line that opened one or more heredocs, and only by the per-line
# view's data-body exclusion (see Get-SegmentView). A yes lets that view skip the body lines; a no keeps
# today's reading, which scans them raw.
#
# AN ALLOWLIST OF PROGRAMS KNOWN NOT TO RUN THEIR INPUT, NEVER A LIST OF ONES THAT DO. Get-FlagOwner's
# interpreter list is the wrong instrument here: it has to be complete to be safe, and it is not --
# `source /dev/stdin <<'EOF'` and `at now <<'EOF'` both run the body and neither is on it. An unknown
# program answers no, and no costs only the over-deny this change removes, never a hole.
#
#   * Every command on the line must OWN a heredoc, and its program must be a BARE `cat` or `tee`,
#     which copy their input and run nothing. `git commit -F - <<'EOF'` is left out on purpose: a git
#     alias can be a shell command that reads stdin, so git reading a body is not provably data. It
#     keeps its over-deny.
#   * NO OTHER COMMAND MAY SHARE THE LINE, and that is narrower than a first draft on purpose. That
#     draft allowed a list of "harmless" programs beside the owner, and code review measured two ways
#     through it: `cat <<'EOF' > git && ./git` (the list was matched on the BASENAME, so `./git` passed
#     as git and ran the file just written), and `cat <<'EOF' > .git/hooks/pre-commit && git commit`
#     (git runs a hook it did not write). A bare name is no safer: `cat <<'EOF' > ~/bin/ls && ls` runs
#     it through PATH. No name on the line can be proved not to run the body, so nothing else is let on
#     the line. The fleet idiom, `cat > msg.txt <<'EOF'` with `git commit -F msg.txt` on a LATER line,
#     is unaffected -- and a later line is the stated residual in Get-SegmentView.
#   * A PATH to cat or tee (`./cat`, `/tmp/tee`) is not the program, so it answers no.
#
# THE SPLIT IS DELIBERATELY CRUDE, AND CRUDE FAILS CLOSED. Pieces break on every separator character,
# quoted or not, and on `(` and a backtick, so a separator inside a quoted word or a substitution only
# adds a piece that owns no heredoc. The first word of a piece is its program, after `NAME=value`
# prefixes; a leading redirection, a keyword such as `if`, or a quoted program name is not a bare cat
# or tee, so each answers no. `>&` and `<&` are redirections, not separators.
function Test-HeredocLineIsDataOnly([string]$Line) {
    $owners = @('cat', 'tee')
    $sawOwner = $false
    foreach ($piece in ($Line -split '[;|()`\r\n]|(?<![<>])&')) {
        $toks = @($piece -split '\s+' | Where-Object { $_ -and $_ -notmatch '^[A-Za-z_][A-Za-z0-9_]*=' })
        if ($toks.Count -eq 0) { continue }
        if (-not $piece.Contains('<<')) { return $false }
        $name = ($toks[0] -replace '(?i)\.exe$', '').ToLowerInvariant()
        if ($owners -notcontains $name) { return $false }
        $sawOwner = $true
    }
    $sawOwner
}

# THE COMMAND'S LOGICAL LINES: a newline INSIDE a quoted span does not end a line (BACKLOG #1429).
#
# Get-ScannableSegments splits on newlines before any quoting is considered, so a quoted span crossing
# a newline is an unterminated quote on one line and a stray quote on the next. When a gated command
# sits on a line carrying the CLOSING quote of one such span and the OPENING quote of the next, those
# two pair ACROSS it and blank it. This function carries the quote state across the newline instead,
# so each span is one span, and it feeds a SECOND view of the command (see the caller). It never
# replaces the per-line view.
#
# CARRYING QUOTE STATE IS ONLY AS GOOD AS THE QUOTE MODEL, and a naive carry is worse than the split.
# A quote the SHELL reads as data then opens a span, runs across the newline and blanks the live line
# below it. Measured with a naive carry on origin/main's gate: ten shapes that DENY per line went to
# ALLOW, all pinned in tests/test_worktree_gate_line_split_discriminator.py. So these are modelled,
# for the two hosts whose quoting this file already models ('posix' and 'pwsh'):
#   * a COMMENT: `#` at the start of a word, to the end of the line. Word start is per host and
#     MEASURED: bash needs whitespace or an operator before it (`echo 'x'#c` prints `x#c`); pwsh also
#     starts one straight after a closing quote (`Write-Output 'x'#c` prints `x`). Dropped.
#   * a PowerShell BLOCK comment `<# ... #>`, which spans lines. Dropped.
#   * a POSIX HEREDOC. Its body starts after the logical line holding `<<WORD` and ends at a line
#     equal to WORD (tabs stripped for `<<-`). The body is CODE only when an interpreter reads it
#     (`bash <<'EOF'`), so the program is asked of Get-FlagOwner, the same allowlist the `-c`
#     recursion uses. An interpreter's body is split again under ITS convention and added after the
#     line that opened it; any other program's body is data and is left out of this view.
#   * a PowerShell HERE-STRING, `@'` or `@"` ending its line, closed by `'@` or `"@` at column 0
#     (MEASURED: pwsh refuses whitespace before the terminator). The here-string becomes an empty
#     quoted word, so the rest of its statement stays on its line, and its body is left out.
#
# LEFT OUT OF THIS VIEW IS NOT LEFT UNSCANNED. The per-line view still scans every body line raw,
# exactly as before. Leaving data out is what stops a document that QUOTES a straddle -- this item's
# own repro, written to a file through a heredoc -- from denying here.
#
# BOUNDED, BECAUSE THIS RUNS ON EVERY TOOL CALL UNDER A HOOK TIMEOUT. A body is split with -NoNest,
# which reads no further heredoc or here-string. Unbounded, N unterminated heredocs nested N deep
# and scanned the tail N times: a 600-line command went from 2 s to 22 s, measured, past the 15 s
# hook timeout -- and a killed hook lets the command through (NOT for the shell entry: see THE SHELL
# ENTRY'S TIMEOUT near the top). One level keeps it linear.
# Any other convention ('cmd', 'none') gets the plain per-line split back, so it has no second view.
#
#   * a SUBSTITUTION inside a double-quoted word -- `$( ... )` on both hosts, a backtick pair on
#     posix -- where quoting starts afresh, so `"$(echo "x")"` is ONE word. Found by
#     Find-SubstitutionEnd, and the whole word becomes an empty quoted word here, so the flat
#     Remove-QuotedSpans agrees with it. ONLY WHEN IT CLOSES ON ITS OWN LINE.
#   * bash's ANSI-C `$'...'`, where `\'` does not close the word. Also becomes an empty quoted word.
#
# WHEN THE MODEL CANNOT FOLLOW, THE LINE FALLS BACK. A substitution that spans lines, or an ANSI-C
# word with no closer, marks the logical line, and it is handed back as its PHYSICAL lines -- the
# per-line view's own reading, so this view adds nothing there and costs nothing there. The case that
# matters is `git commit -m "$(cat <<'EOF' ... EOF)"`, this fleet's everyday commit idiom: a body
# line holding a double-quoted phrase mis-paired under a flat model, exposed the quoted words, and
# DENIED text that never runs. MEASURED on the PowerShell tool with
# `Write-Output "$(Write-Output "x")<NL>Write-Output "git reset --hard" done"`: ALLOW before this
# view, DENY with a flat model, ALLOW with this one.
#
# WHAT IS STILL NOT MODELLED, read as "at least these": a substitution that spans lines (it falls
# back, as above, so a straddle on the SAME logical line as one is not seen here); a heredoc whose
# reader comes AFTER it (`cat <<'EOF' | bash`), since the reader is asked of the text before `<<`;
# comments and heredocs inside a substitution; PowerShell's typographic quotes.
#
# Where the model is wrong in a way it does not detect, the second view can mis-pair, and that is
# why it is a second view: every rule reaches a segment through a continue-or-deny loop, so the
# per-line segments still deny exactly what they denied before. The ANSI-C and nesting shapes are
# pinned as must-stay rows for that reason.
function Split-LogicalLines([string]$Text, [string]$Convention, [switch]$NoNest,
    [System.Collections.Generic.List[int]]$DataBodyLines = $null) {
    $posix = $Convention -eq 'posix'
    $pwsh = $Convention -eq 'pwsh'
    if (-not ($posix -or $pwsh)) { return @($Text -split '\r?\n') }
    # Mirrors Remove-QuotedSpans exactly, escape rule included. The scan of each logical line is that
    # function's output, so the two must agree about where every span opens and closes.
    $esc = Get-EscapeChar $Convention
    $hasEsc = $esc -ne [char]0
    $wordStartAfter = $(if ($posix) { ';&|()<>' } else { ';&|(){}''"' })
    $out = [System.Collections.Generic.List[string]]::new()
    # Heredoc and here-string bodies, added after the logical line that opened them.
    $nested = [System.Collections.Generic.List[string]]::new()
    $heredocs = [System.Collections.Generic.List[object]]::new()
    $sb = [System.Text.StringBuilder]::new()
    $quote = [char]0
    # Set when the current logical line holds a shape this model cannot follow (see above).
    $unmodelled = $false
    # Where the open quoted span began in $sb, and whether it held a substitution that was modelled.
    $spanAt = -1
    $complexSpan = $false
    # Positions past which a here-string terminator is already known to be absent, per quote.
    $noTerminatorFrom = @{}
    # Where the current logical line began in $Text, and a running newline count, for the data-body
    # line numbers handed back through $DataBodyLines (BACKLOG #1072).
    $lineStart = 0
    $nlAt = 0
    $nlCount = 0
    $n = $Text.Length
    $i = 0
    while ($i -lt $n) {
        $ch = $Text[$i]
        if ($quote -ne [char]0) {
            if ($hasEsc -and $quote -eq '"' -and $ch -eq $esc -and $i + 1 -lt $n) {
                [void]$sb.Append($ch).Append($Text[$i + 1]); $i += 2; continue
            }
            # A substitution inside a double-quoted word starts a fresh quoting context on both hosts.
            # Once the line has fallen back nothing more is modelled on it, which also bounds the cost.
            if ($quote -eq '"' -and -not $unmodelled -and
                (($ch -eq '$' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '(') -or ($posix -and $ch -eq '`'))) {
                $end = Find-SubstitutionEnd $Text $i $Convention
                if ($end -gt $i) {
                    [void]$sb.Append($Text.Substring($i, $end - $i)); $i = $end; $complexSpan = $true; continue
                }
                $unmodelled = $true
            }
            if ($ch -eq $quote) {
                $quote = [char]0
                if ($complexSpan) {
                    # The whole word, substitution included, as the empty word Remove-QuotedSpans
                    # would have made of a simple one.
                    $sb.Length = $spanAt; [void]$sb.Append('""'); $complexSpan = $false; $i++; continue
                }
            }
            [void]$sb.Append($ch); $i++; continue
        }
        if ($ch -eq "`n") {
            $line = $sb.ToString().TrimEnd([char]13); [void]$sb.Clear(); $i++
            if ($unmodelled) { $out.AddRange([string[]]@($line -split '\r?\n')) } else { $out.Add($line) }
            # Only asked when a caller wants the data-body lines, and only of a line the model followed.
            $dataLine = $null -ne $DataBodyLines -and $heredocs.Count -gt 0 -and -not $unmodelled -and
                (Test-HeredocLineIsDataOnly $Text.Substring($lineStart, $i - 1 - $lineStart))
            $unmodelled = $false
            foreach ($h in $heredocs) {
                if ($dataLine) {
                    $nlCount += ($Text.Substring($nlAt, $i - $nlAt).Split("`n").Count - 1); $nlAt = $i
                }
                $bodyFirst = $nlCount
                $bodyLines = 0
                $terminated = $false
                # An unterminated body runs to the end of the text, as bash reads it.
                $body = [System.Text.StringBuilder]::new()
                while ($i -lt $n) {
                    $e = $Text.IndexOf("`n", $i)
                    if ($e -lt 0) { $e = $n }
                    $line = $Text.Substring($i, $e - $i)
                    $i = $e + 1
                    $bare = $line.TrimEnd([char]13)
                    if ($h.Tabs) { $bare = $bare.TrimStart([char]9) }
                    if ($bare -ceq $h.Word) { $terminated = $true; break }
                    [void]$body.Append($line).Append("`n")
                    $bodyLines++
                }
                if ($h.Conv -ne 'none') {
                    $nested.AddRange([string[]]@(Split-LogicalLines $body.ToString() $h.Conv -NoNest))
                }
                elseif ($dataLine -and $h.Quoted -and $terminated) {
                    for ($k = 0; $k -lt $bodyLines; $k++) { $DataBodyLines.Add($bodyFirst + $k) }
                }
            }
            $heredocs.Clear()
            $lineStart = [Math]::Min($i, $n)
            foreach ($x in $nested) { if ($x.Trim()) { $out.Add($x) } }
            $nested.Clear()
            continue
        }
        if ($hasEsc -and $ch -eq $esc -and $i + 1 -lt $n) {
            [void]$sb.Append($ch).Append($Text[$i + 1]); $i += 2; continue
        }
        $prev = $(if ($i -gt 0) { $Text[$i - 1] } else { [char]10 })
        $wordStart = [char]::IsWhiteSpace($prev) -or $wordStartAfter.IndexOf($prev) -ge 0
        if ($wordStart -and $ch -eq '#') {
            $e = $Text.IndexOf("`n", $i)
            $i = $(if ($e -lt 0) { $n } else { $e })
            continue
        }
        if ($pwsh -and $wordStart -and $ch -eq '<' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '#') {
            $e = $Text.IndexOf('#>', $i + 2)
            $i = $(if ($e -lt 0) { $n } else { $e + 2 })
            [void]$sb.Append(' ')
            continue
        }
        # `<<` but not `<<<` (a here-STRING in bash, one word, no body) and not the tail of one.
        if ($posix -and -not $NoNest -and $ch -eq '<' -and $i + 2 -lt $n -and $Text[$i + 1] -eq '<' -and
            $Text[$i + 2] -ne '<' -and $prev -ne '<') {
            $j = $i + 2
            $tabs = $Text[$j] -eq '-'
            if ($tabs) { $j++ }
            while ($j -lt $n -and ($Text[$j] -eq ' ' -or $Text[$j] -eq "`t")) { $j++ }
            # The delimiter word, quotes and backslashes removed, as bash compares it.
            $word = [System.Text.StringBuilder]::new()
            $wq = [char]0
            # Any quoting in the word, a quote or a backslash, turns expansion OFF in the body.
            $quotedWord = $false
            while ($j -lt $n -and $Text[$j] -ne "`n") {
                $c = $Text[$j]
                if ($wq -ne [char]0) {
                    if ($c -eq $wq) { $wq = [char]0 } else { [void]$word.Append($c) }
                    $j++; continue
                }
                if ($c -eq "'" -or $c -eq '"') { $wq = $c; $quotedWord = $true; $j++; continue }
                if ($c -eq '\' -and $j + 1 -lt $n) {
                    [void]$word.Append($Text[$j + 1]); $quotedWord = $true; $j += 2; continue
                }
                if ([char]::IsWhiteSpace($c) -or ';&|<>()'.IndexOf($c) -ge 0) { break }
                [void]$word.Append($c); $j++
            }
            if ($wq -eq [char]0 -and $word.Length -gt 0) {
                # Which program reads the body: the text of this line before `<<` is its command.
                $heredocs.Add([pscustomobject]@{
                    Word = $word.ToString(); Tabs = $tabs; Conv = (Get-FlagOwner $sb.ToString())
                    Quoted = $quotedWord
                })
                [void]$sb.Append($Text.Substring($i, $j - $i))
                $i = $j
                continue
            }
        }
        if ($pwsh -and -not $NoNest -and $ch -eq '@' -and $i + 1 -lt $n -and
            ($Text[$i + 1] -eq "'" -or $Text[$i + 1] -eq '"')) {
            $hq = $Text[$i + 1]
            $eol = $Text.IndexOf("`n", $i + 2)
            if ($eol -ge 0 -and $Text.Substring($i + 2, $eol - $i - 2).Trim().Length -eq 0) {
                # A NATIVE search, and a failed one is remembered. A per-line loop here rescanned the
                # tail for every opener without a closer: 4,500 such lines took 24.7 s against 3.5 s
                # before this view, MEASURED, past the hook's timeout -- and a killed hook allows (NOT for
                # the shell entry: see THE SHELL ENTRY'S TIMEOUT near the top).
                $term = -1
                $key = [string]$hq
                if (-not ($noTerminatorFrom.ContainsKey($key) -and $eol -ge $noTerminatorFrom[$key])) {
                    $t = $Text.IndexOf(("`n" + $hq + '@'), $eol, [System.StringComparison]::Ordinal)
                    if ($t -ge 0) { $term = $t + 1 } else { $noTerminatorFrom[$key] = $eol }
                }
                # An unterminated here-string is a parse error and runs nothing; it falls through to
                # the ordinary quote below, which leaves the rest visible.
                if ($term -ge 0) {
                    [void]$sb.Append("''")
                    $i = $term + 2
                    continue
                }
            }
        }
        if ($posix -and $ch -eq "'" -and $prev -eq '$' -and -not $unmodelled) {
            # `$'...'` is bash's ANSI-C quoting, where `\'` does not close the word.
            $k = $i + 1
            while ($k -lt $n -and $Text[$k] -ne "'") { $k += $(if ($Text[$k] -eq '\') { 2 } else { 1 }) }
            if ($k -lt $n) { [void]$sb.Append("''"); $i = $k + 1; continue }
            $unmodelled = $true
        }
        if ($ch -eq '"' -or $ch -eq "'") { $quote = $ch; $spanAt = $sb.Length; $complexSpan = $false }
        [void]$sb.Append($ch); $i++
    }
    # A span still open here is unterminated. The rest stays ONE line, which Remove-QuotedSpans
    # emits raw from the opener -- visible, so it fails closed rather than swallowing the tail.
    $line = $sb.ToString()
    if ($unmodelled) { $out.AddRange([string[]]@($line -split '\r?\n')) } else { $out.Add($line) }
    foreach ($x in $nested) { if ($x.Trim()) { $out.Add($x) } }
    $out.ToArray()
}

# ONE COMPUTATION PER COMMAND, SHARED BY THE THREE RULE SITES (BACKLOG #1429). Each site used to
# rebuild the same segments from the same command. The second view made that cost worth removing: the
# hook runs under a timeout, and a hook killed by it lets the command through (NOT for the shell
# entry: see THE SHELL ENTRY'S TIMEOUT near the top). The key is the whole
# command and its convention, and no site modifies a segment, so a hit returns exactly what a rebuild
# would.
function Get-ScannableSegments([string]$Cmd, [string]$Convention = 'none') {
    $key = "$Convention`0$Cmd"
    if ($null -eq $script:SegmentCache -or $script:SegmentCache.Key -cne $key) {
        $script:SegmentCache = @{ Key = $key; Segments = @(Get-SegmentView $Cmd $Convention) }
    }
    $script:SegmentCache.Segments
}

function Get-SegmentView([string]$Cmd, [string]$Convention = 'none', [string[]]$LogicalLines = $null) {
    # Fold line continuations FIRST, or the per-line split below separates `git \` from its verb and the
    # rule stops seeing the command at all. Prose does not end a line with a continuation character, so
    # this does not resurrect the `echo about to merge stuff` false positive.
    $folded = $Cmd -replace '\\\r?\n[ \t]*', ' '
    $folded = $folded -replace '`\r?\n[ \t]*', ' '

    # PHYSICAL lines, unless the caller handed down LOGICAL ones -- which only the second view at
    # the end of this function does (BACKLOG #1429).
    $lines = @(if ($null -ne $LogicalLines) { $LogicalLines } else { $folded -split '\r?\n' })

    # A DATA HEREDOC'S BODY IS NOT A COMMAND, AND THIS VIEW USED TO READ IT AS ONE (BACKLOG #1072).
    # `cat <<'EOF' > notes.txt` whose body quotes a disarm line refused under rule 3c, and the same
    # body quoting `git reset --hard` refused under rule 3 -- on the fleet's own documentation and
    # commit-message tooling. The logical view below already left such a body out; this view scanned
    # every body line raw. The lines Split-LogicalLines reports as a data body are blanked here, in
    # place, so line numbers hold. The blanked text also drops out of each later line's Prior, which is
    # right: it never ran, so it cannot have set anything a later line inherits.
    #
    # THIS IS THE ONE PLACE THE SECOND VIEW'S MODEL CAN REMOVE A PER-LINE DENY, so it is fenced four
    # ways, and each fence is a must-trip row in tests/test_worktree_gate_control_plane.py. A body is
    # blanked only when ALL of these hold; anything else keeps the raw reading:
    #   1. the delimiter word is QUOTED (`<<'EOF'`, `<<"EOF"`, `<<\EOF`), so the shell expands nothing
    #      in the body -- an unquoted body's `$( )` and backtick RUN;
    #   2. the body is TERMINATED by a line the shell accepts, so the model is not guessing its end;
    #   3. the opening line was followed by the quote model rather than handed back as physical lines;
    #   4. Test-HeredocLineIsDataOnly says the opening line holds nothing but bare `cat`/`tee` heredoc
    #      owners -- no other command at all, since no program name can be proved not to run the body.
    # A body the model mis-places, because a quote it reads differently from bash hides or invents a
    # `<<`, is what this fencing cannot see. That is at least the residual set Split-LogicalLines
    # already lists as not modelled.
    #
    # WHAT STAYS OPEN, deliberately: a body written to a file and run on a LATER line
    # (`cat <<'EOF' > s.sh` then `bash s.sh`). That is the same reach `echo '<gated>' > s.sh` already
    # has -- a quoted span is blanked before any rule reads it -- so this adds no new class of bypass.
    # Only the Bash tool's convention models a heredoc, so nothing changes for any other tool.
    $physicalLines = $lines
    $logical = $null
    if ($null -eq $LogicalLines -and $Convention -eq 'posix' -and $lines.Count -gt 1 -and
        $folded.Length -le 100000 -and $folded.Contains('<<')) {
        $dataBodyLines = [System.Collections.Generic.List[int]]::new()
        $logical = @(Split-LogicalLines $folded $Convention -DataBodyLines $dataBodyLines)
        if ($dataBodyLines.Count -gt 0) {
            # A COPY, so the comparison with the logical view below still reads the physical lines.
            $lines = [string[]]$lines.Clone()
            foreach ($k in $dataBodyLines) { if ($k -lt $lines.Count) { $lines[$k] = '' } }
        }
    }

    # ONE LEVEL of interpreter recursion -- and the flag is recognised by a RULE, never by a list of
    # spellings. What stood here was a fixed list of literals (`-c|-lc|-ec|-Command|-EncodedCommand` plus
    # `/[ckCK]`, matched case-SENSITIVELY), and it carried a small minority of the family it was naming.
    # Every spelling it missed was a route around the WHOLE gate: the argument reverted to an ordinary
    # quoted span, was blanked below, and its contents became invisible to rules 3, 3b, 3c and 3d alike --
    # so whatever a session could not do directly, it could do inside `pwsh -Com '...'`. BACKLOG #1097.
    #
    # MEASURED BY DRIVING THE REAL BINARIES on this box (pwsh 7.6.4, Windows PowerShell 5.1, Git Bash
    # 5.2.37, cmd.exe on Windows 10.0.26200) rather than read off documentation:
    #   * PowerShell binds a parameter by any unambiguous PREFIX of its name, so EVERY spelling from `-C`
    #     to `-Command` runs, on BOTH hosts. `-Com` and `-Comm` were working spellings the list omitted.
    #   * `-Cm`, `-Cmd`, `-Cnd` and `-Comd` do NOT run: each is reported as a script-file name. That
    #     negative BOUNDS the family -- it is the prefixes of the parameter name, never any letter
    #     cluster -- which is why the mandatory `\s+` after the flag is load-bearing and why a matcher
    #     spelled `-C[a-z]*` would be a widening this must not make.
    #   * Matching is case-INsensitive: `-command`, `-COM` and `-CoMmAnD` all run. The old patterns went
    #     through [regex]::Matches with no options, i.e. case-SENSITIVELY, so plain lowercase `-command`
    #     was a bypass sitting immediately beside the one spelling that was covered.
    #   * Both hosts take the same parameter under the `/` sigil: `/c`, `/Com`, `/COMMAND` run. The old
    #     `/[ckCK]` pattern reached `/c` alone and only DOUBLE-quoted, so `/c '...'` allowed while
    #     `/c "..."` denied -- the verdict turned on the quote character rather than on what ran.
    #   * A POSIX shell takes its command in a short-option CLUSTER and the cluster is open-ended: Git
    #     Bash runs `-c`, `-lc`, `-ec`, `-xc`, `-euc`, `-euxc` and `-ic`. The list held three of those.
    #   * cmd.exe accepts its switches CONCATENATED: `/Q/C`, `/q/c`, `/s/c` and `/V:ON/C` all run.
    #
    # WHY A RULE AND NOT A LONGER LIST. A longer list has the same shape as the defect and decays the same
    # way; this one had already lost `-Com`, `-command`, `/Com`, `-xc` and `/Q/C`. What is written below
    # is the GENERATING RULE for the family -- a sigil then a prefix of the parameter name in any case; a
    # shell cluster ending in the command letter; a cmd switch run ending in /c or /k -- so a spelling
    # nobody enumerated is covered the day someone types it. That is CLAUDE.md section 11's "prefer 'at
    # least' to an enumeration" applied to a matcher, and the same move rule 1b makes with its shape
    # backstop. The prefix alternation is BUILT rather than typed for the same reason: a hand-typed one is
    # the list again, and it would drift from the word it is supposed to describe.
    #
    # WHAT IT DELIBERATELY DOES NOT REACH -- stated here so the next reader infers no stronger claim:
    #   * `-EncodedCommand` stays a LITERAL and is NOT prefix-expanded. Its argument is base64, so
    #     recursing into it yields nothing any rule can read and the entry has never changed a verdict.
    #     Expanding it would mean matching `-e`, which sweeps in `sed -e "s/git checkout/x/"` -- a real
    #     command shape -- for no gain. A base64 payload is a fail-open in EVERY spelling: a different
    #     defect, and no flag matcher closes it.
    #   * A cluster with letters AFTER the command letter (`bash -cl`, measured to run). The only rule
    #     that catches it is "a cluster CONTAINING c", and that also matches `-Comd`, which would delete
    #     the bound above. A stated residual beats a matcher that has stopped describing a family.
    #   * `-File <script>`: the code is not in the command at all -- the shell-write blind spot the
    #     docstring already names.
    #   * NO FLAG AT ALL. Measured in the #1097 second pass: `powershell "<script>"` RUNS on Windows
    #     PowerShell 5.1, which treats its first unrecognised argument as the command. (pwsh 7 does not
    #     -- it reports the argument as a script-file name -- and neither does bash or cmd.) That span is
    #     quoted, so it is blanked below and every rule is blind to it. NO FLAG MATCHER CLOSES THIS, and
    #     it is recorded rather than half-fixed for that reason: catching it needs a matcher keyed on the
    #     INTERPRETER'S NAME instead of on a flag, which is a different rule with a different false-deny
    #     profile (it would have to decide what counts as an interpreter, and `ssh box "git checkout
    #     main"` is the shape sitting next to it that must keep allowing). It is the one residual this
    #     audit ADDED to this list rather than inherited.
    #   * More than one level of nesting, unchanged from before (BACKLOG #1066/#1067 record it).
    #   * A quoted argument SPANNING LINES -- REACHED NOW, BY THE SECOND VIEW (BACKLOG #1429); the
    #     entry is kept for its history. The split above is per line. **THIS ENTRY USED TO
    #     SAY "Both multi-line forms deny today anyway", AND THAT IS MEASURED FALSE.** The claim is
    #     corrected in place rather than deleted, because it is a compensating control resting on a
    #     false premise: it told the next reader the class was harmless, so nobody probed it.
    #
    #     What it got right is that every line reaches the scanner RAW. What it missed is that the
    #     payload line does not only carry the git token -- it can also carry ONE QUOTE FROM EACH of the
    #     two multi-line spans around it, and those two pair ACROSS the gated command and blank it.
    #     Which is #1229's straddle exactly, reached through the line split instead of the pass order.
    #     MEASURED on the gate before #1429, cwd inside the governed repo, with the middle statement pinned
    #     to whether it RUNS (`expr 111 \* 3` and `111*3` -> 333, so an echo-back proves nothing):
    #
    #         echo 'a<NL>b' ; git -C <governed> checkout main ; echo 'c<NL>d'    bash 333    ALLOW
    #         echo "a<NL>b" ; git -C <governed> checkout main ; echo "c<NL>d"    bash 333    ALLOW
    #         Write-Output 'a<NL>b' ; git -C <governed> reset --hard ; ...       pwsh 333    ALLOW
    #         Write-Output "a<NL>b" ; git -C <governed> reset --hard ; ...       pwsh 333    ALLOW
    #
    #     THE FOURTH ROW WAS MISSING AND THE COUNT WENT OUT AS THREE. Both tools times both quote
    #     characters is four; the double-quoted PowerShell row measures identically and was simply
    #     never probed. Read the number as AT LEAST four -- nothing here ranged over the whole input
    #     space, so it is a floor rather than an enumeration.
    #
    #     THE CLASS IS NARROWER THAN THIS ENTRY'S OWN HEADING SAYS, and BACKLOG #1427's opposite
    #     reading is why the wording matters rather than being pedantry. That row tabled the per-line
    #     split as "6 spellings driven, 0 allowed" and cited the sentence corrected above. Both
    #     readings are true, OF DIFFERENT SHAPES. The hole needs the gated command on a line carrying
    #     the CLOSING quote of one newline-crossing span AND the OPENING quote of the next. Give it a
    #     line of its own, drop one of the two spans, or put both spans on the same side of it, and it
    #     DENIES. Measured 2026-09-04 over 36 spellings with five controls in every batch: 4 allowed,
    #     all four that one shape. The near-miss neighbours are pinned as must-KEEP-denying rows in
    #     tests/test_worktree_gate_line_split_discriminator.py, so a fix has both halves to hold.
    #
    #     CLOSED BY BACKLOG #1429, AS A SECOND VIEW AND NOT AS A NEW SPLIT. The per-line segments are
    #     still emitted, unchanged. After all of them, this function runs again over the command's
    #     LOGICAL lines (Split-LogicalLines), where a newline inside a quoted span does not end a
    #     line. Each span is then blanked whole, so the gated command between two of them is visible.
    #     An interpreter argument spanning lines is extracted from a logical line, so the recursion
    #     reaches it, and its payload is split into logical lines under its own convention.
    #
    #     REPLACING the per-line view was measured and refused. A naive carry turned ten per-line
    #     DENYs into ALLOWs, and even the modelled one cannot follow a substitution that spans
    #     lines (see Split-LogicalLines). As a second view it can only ADD a deny, which is the
    #     argument the cmd view below already rests on.
    #
    #     THE COST IT KEEPS, stated so it is not read as an oversight: a gated command INSIDE one
    #     multi-line span never runs, yet still DENIES through its per-line segment. That is the
    #     `gated_inside_span_never_runs` false positive in the discriminator suite, kept rather than
    #     traded for a fail-open. BACKLOG #1086's message-flag blanking is a different change and
    #     does not close any of this.
    #
    # COST, measured rather than assumed: recursion only ADDS a scan line, and a line still needs a git
    # token AND a gated verb to deny, so a path argument behind a family flag (`git -C "<path>"`,
    # `tar -C "<dir>"`) changes no verdict.
    #
    # THIS PARAGRAPH USED TO NAME A CLASS THAT NO LONGER EXISTS, and the correction matters more than
    # the deletion would. It said the one widening was "a search whose PATTERN spells a git command --
    # `grep -vc "git checkout main"` now denies where it did not", and called that acceptable because
    # `grep -c` had always denied. Both halves were true and the conclusion was wrong: the flag shape
    # is not evidence of interpreter-ness at all, and 28 of 33 non-interpreter invocations matched it.
    # A flag match is now a QUESTION, answered by Get-FlagOwner below, and a program that does not
    # execute its argument gets no recursion. `grep -c 'git reset --hard' history.log` allows.
    #
    # ---------------------------------------------------------------------------------------------
    #
    # THE SIGIL IS GENERATED TOO, and it was not (BACKLOG #1097, second pass). The rule above generated
    # the PREFIX and then hard-coded `[-/]` beside it -- a hand-typed two-member class inside a fix whose
    # whole purpose was to stop hand-typing enumerations. Measured on the same binaries:
    #   * `pwsh --command`, `--Com` and `--c` all RUN. The double dash is the ORDINARY POSIX spelling on
    #     the platform this repo targets, so it is the sigil reached for by habit rather than by intent,
    #     and every prefix and case worked under it while the gate saw none of them.
    #   * PowerShell's argument parser treats three UNICODE dashes as dash-equivalents: U+2013 (en),
    #     U+2014 (em) and U+2015 (horizontal bar). All three bind the parameter -- singly on both hosts,
    #     and DOUBLED on pwsh 7.
    #   * THE SLASH SIGIL IS INVERTED ON THE BASH-TOOL PATH, and the line below ("a slash never doubles")
    #     is true only of a pwsh spawned FROM a PowerShell parent. This hook scans BOTH tool names
    #     through one matcher (see the tool_name dispatch further down), and a Bash tool call goes
    #     through Git Bash, which applies MSYS argument conversion BEFORE the child sees the string.
    #     Measured with an argv printer through Git Bash 5.2.37:
    #         typed `/c`         -> child gets `C:/`                          does NOT run
    #         typed `//c`        -> child gets `/c`                           RUNS
    #         typed `/Command`   -> child gets `C:/Program Files/Git/Command`  does NOT run
    #         typed `//Command`  -> child gets `/Command`                     RUNS
    #         typed `///Command` -> child gets `//Command`                    does NOT run
    #     So on that path this gate DENIES `/Command`, which cannot run, and ALLOWS `//Command`, `//c`
    #     and `//Com`, which do -- including `pwsh //Command "git config core.hooksPath /dev/null"`.
    #     INHERITED from the matcher this replaces and UNCHANGED here, so it is disclosed rather than
    #     closed. The must-ALLOW row that used to assert `//` was REMOVED from
    #     tests/test_worktree_gate_interpreter_sigils.py, because asserting it made the inversion a
    #     requirement and would have forced a later fix to delete a green test; a residual tripwire
    #     row replaces it, pinning the ALLOW as KNOWN rather than as correct.
    #
    #     WHAT CLOSING IT WOULD COST, measured rather than assumed -- and the first version of this
    #     note got this WRONG, which is why the number is here instead of an adjective. It claimed a
    #     "UNC-shaped false-deny surface (`ls //server/share/c "..."`)". That is FALSE: rebuilt the
    #     pattern with a `//?` sigil and drove it -- `ls //server/share/c "..."`,
    #     `ls //fileserver/c$/logs "..."` and `ls //nas/backup/c "..."` match under NEITHER the
    #     shipped sigil NOR the widened one, because `(?:^|\s)` anchors before the first slash and
    #     `$sigil` feeds `$psFlag` only, so what follows must be a prefix of `command`. The real new
    #     surface is a bare `//c` / `//com` / `//command` / `//cwa` token followed by a quoted span --
    #     narrow, not UNC. So the deferral rests on it being a BEHAVIOUR CHANGE to a security control
    #     that wants its own adversarial verification, NOT on a false-deny cost. Stated plainly
    #     because a compensating control resting on a false premise is itself the defect.
    #
    #     THE cmd.exe HALF IS A DIFFERENT SHAPE, and naming only the `//` spellings above would make
    #     this list read as complete when it is not. Measured through Git Bash with an inert payload:
    #         cmd /c    -> does NOT run      cmd //c    -> RUNS
    #         cmd ///c  -> does NOT run      cmd ////c  -> RUNS
    #     i.e. cmd runs on the EVEN slash counts, because MSYS strips one and cmd.exe tolerates the
    #     rest, while pwsh runs only on exactly `//` (`pwsh ///Command` and `////Command` were both
    #     measured NOT to run, which is why `///` is still a must-ALLOW row on the PWSH test). All the
    #     executing cmd spellings are ALLOWed here and on the matcher this replaces. Read this list as
    #     "AT LEAST these", never as an enumeration.
    #
    #     PRECONDITION, because the table above is a fact about a CONFIGURATION and not about the
    #     characters: it assumes DEFAULT MSYS path conversion. With `MSYS_NO_PATHCONV=1` or
    #     `MSYS2_ARG_CONV_EXCL='*'` the child receives `/Command` verbatim and THAT runs while
    #     `//Command` does not -- the whole table inverts. Both were verified unset on this box.
    #     Neither the removal of the `//` must-ALLOW row nor the keeping of `///` changes under either
    #     configuration, so the conclusions hold; the SPELLINGS do not.
    #   * A dash-family character may be doubled only WITH ITSELF. Three or more is refused, a mixed pair
    #     (`-` then U+2013) is refused, and a slash never doubles ON A POWERSHELL PARENT (see the
    #     inversion above for the Bash-tool path). That is why the sigil below is spelled
    #     with a BACKREFERENCE and not `{1,2}`: `{1,2}` would admit the twelve mixed DASH-FAMILY pairs
    #     and `+` would admit every length, and both describe a family that does not exist. Both
    #     widenings were RUN as mutants, and each reddens the bounded-ness test and nothing else.
    # Spelled with \u escapes rather than literals so this file stays pure ASCII -- U+2015 does not
    # encode in cp1252 at all, and this gate is read on a stock Windows console (CLAUDE.md section 11).
    $sigil = '(?:(?<sg>[-\u2013\u2014\u2015])\k<sg>?|/)'

    # WHICH PARAMETERS INTRODUCE CODE, and HOW EACH ONE BINDS -- both measured, never read off docs.
    # A generated prefix family cannot generate a parameter it was never told about, and `pwsh -h` lists
    # a SECOND one: `-CommandWithArgs | -cwa`. `-cwa`, `-CWA` and the full name each run arbitrary code
    # and NONE is reachable from prefixes of `command` (`-Command` needs whitespace next; the full name
    # continues with `W`). So the set is carried explicitly and the binding rule is per member.
    $psPrefixWords = @('command')                                   # binds on ANY prefix: -c .. -command
    # EXACT only, and the negative is what keeps it that way: `-cw` is one character short and refuses,
    # `-cwar` one over and refuses, and every prefix between `-Command` and `-CommandWithArgs` refuses.
    # A second generated ladder here would sweep in `-cw` and, through it, any two-letter flag in c.
    # `encodedcommand` stays exact for the older reason recorded below -- expanding it means matching
    # `-e`, which sweeps in `sed -e "s/git checkout/x/"` for a payload no rule can read anyway.
    $psExactWords = @('commandwithargs', 'cwa', 'encodedcommand')
    # Longest first: `-Command` must match as `command`, not as `c` with `ommand` left over.
    $psNames = @(
        $psPrefixWords | ForEach-Object { $w = $_; 1..$w.Length | ForEach-Object { $w.Substring(0, $_) } }
    ) + $psExactWords | Sort-Object -Property Length -Descending
    $psFlag     = "$sigil(?:$($psNames -join '|'))"
    $shFlag     = '-[a-z]*c'
    $cmdExeFlag = '(?:/[^/\s]+)*/[ck]'

    # THE SEPARATOR IS PER HOST, because the hosts disagree and only one of them was measured before.
    # cmd.exe does NOT require whitespace: `cmd /c"echo ran"` and `cmd /cecho ran` both execute, so the
    # `\s+` demanded of every branch was a PowerShell fact applied to a host that does not share it.
    # PowerShell and a POSIX shell DO require it -- `-CommandWrite-Output ran`, `-Command:x`, `-Command=x`
    # and `bash -cecho ran` were each measured to REFUSE -- so their `\s+` is untouched.
    #
    # WHAT THE `\s+` DOES NOT DO, corrected after this claim was checked and found false. It used to say
    # the mandatory whitespace was "the ONLY thing refusing `-Cm`/`-Cmd`/`-Cnd`/`-Comd`". It is not.
    # Measured by rebuilding this pattern with `\s*` on all three branches and running the four flags
    # through it: all four still fail to match, captured group empty. They are refused because no prefix
    # of `command` ENDS where those flags end -- `cm`, `cn` and `com`+`d` are not prefixes, so the
    # alternation never reaches the separator at all. The separator is irrelevant to that bound, and the
    # paragraph directly below already gives the correct reason to keep the split. Left as a worked
    # example rather than deleted: the false version was persuasive because it named a real bound and a
    # real risk, and only tying it to an instrument -- rebuild the regex, run the four strings -- showed
    # it was attached to the wrong mechanism.
    #
    # THE PROBE THAT CATCHES THE OVER-BROAD EDIT IS THE ATTACHED FORM, `pwsh -Com"<code>"` -- and finding
    # that took a mutant, because the obvious probe does not work. `pwsh -Comd"<code>"` was written here
    # first and was measured to be a NO-OP: relaxing `\s+` to `\s*` on all three branches left the entire
    # suite GREEN, since the quote in `-Comd"` does not sit immediately after any prefix of `command`. In
    # the attached form it does, so the across-the-board relaxation reddens it and the per-host split does
    # not. Recorded because the useless probe LOOKED like the bound: it named the right risk, asserted the
    # right verdict, and could not fail.
    # A FALSE DENY THIS RULE USED TO COST, kept here rather than deleted because the reasoning under it
    # is what a later reader needs, and because this script is what gets installed to
    # %USERPROFILE%\.claude\hooks and travels without the tests:
    #
    #     ls /usr/src/c "git checkout main"      DENIED, and should not have. Now ALLOWs.
    #     ls /usr/src/lib "git checkout main"    ALLOWs  (control: the `/c` ending was the trigger)
    #
    # THE CAUSE IS THE `(?:/[^/\s]+)*` CLUSTER PREFIX IN $cmdExeFlag, not the `\s*` separator beside
    # it. The prefix exists so cmd's CONCATENATED switch runs (`/Q/C`, `/V:ON/C`) are recognised, and
    # it lets an ordinary POSIX path walk in one component at a time: `/usr` `/src` `/c`. Measured by
    # rebuilding the pattern -- the row matches under `\s*` AND under `\s+` (there is a literal space
    # before the quote, so the separator is irrelevant to it), and matches under NEITHER once the
    # cluster prefix is dropped.
    #
    # DO NOT "FIX" IT BY DROPPING THE `\s*`. That does not remove this false deny and it REGRESSES
    # `cmd /c"git checkout main"` from DENY to ALLOW -- the attached form is precisely what `\s*`
    # exists to catch.
    #
    # AND THE CLUSTER PREFIX IS NOT THE SLOPPY PART. An earlier version of this note said "the
    # narrowing that works is to require a cmd-like PROGRAM token before the switch run". That was
    # MEASURED FALSE and it is corrected here, because it is the sentence that sends the next reader
    # at an impossible target. cmd.exe ITSELF accepts arbitrary `/junk` components in a switch run and
    # then executes the quoted payload. Driven against the real binary with a payload that COMPUTES
    # its answer (`set /a 111*3` -> 333, so an echo-back cannot be mistaken for a run), controls in
    # the same batch (`cmd /c` must run, `cmdd /c` must not):
    #     cmd /usr/src/c "<payload>"   RUNS      cmd /zzz/c "<payload>"    RUNS   (z is not a switch)
    #     cmd /mnt/c "<payload>"       RUNS      cmd /usr/lib/k "<payload>" RUNS
    # `/usr` binds as `/U`, `/src` as `/S`, `/zzz` is ignored. So `(?:/[^/\s]+)*/[ck]` is very nearly
    # EXACTLY the family cmd accepts, not an over-match.
    #
    # WHICH MAKES THIS A PROGRAM-IDENTITY PROBLEM -- and that half was right. The sentence that
    # followed it, "and that is why it is not fixed here", was WRONG, and it is corrected rather than
    # deleted because it is the sentence a reader would have acted on. It rested on five candidates
    # that were each defeated by something that EXECUTES: `echo hi;cmd /k`, `(cmd /mnt/c`, an alias, a
    # renamed copy of cmd.exe, and `cmd /d /Q/C` where the program is not adjacent to the switch run.
    #
    # FOUR OF THOSE FIVE SHARE ONE PROPERTY: they break ADJACENCY, not identity. Each candidate asked
    # "is the token immediately left of the switch run a cmd spelling", and each counterexample simply
    # put something between. A LEFTWARD SCAN BOUNDED BY THE LAST COMMAND SEPARATOR is a different
    # instrument, and all four were measured to survive it: `echo hi;cmd /k`, `(cmd /mnt/c`,
    # `cmd /d /Q/C` and `cmd /usr/src/c` all still DENY, because the scan skips options and switches
    # and keeps going left until it reaches `cmd` or a separator. See Get-FlagOwner below.
    #
    # THE FIFTH IS NOT CLOSED AND IS NOT CLAIMED: a renamed copy of cmd.exe, or an alias, is an
    # unknown program name and gets no recursion. That is the same disclosed weakening the caller
    # records for `myrunner -c '<gated>'`, and it is the price of an allowlist.
    #
    # SO THE FALSE DENY IS CLOSED, not kept: `ls /usr/src/c "git checkout main"` ALLOWs. The direction
    # asymmetry the old note ended on still holds and still governs the rest of this file; what
    # changed is that this row no longer costs anything to fix.
    $flagThenSep = "(?:(?:$psFlag|$shFlag)\s+|$cmdExeFlag\s*)"

    # The payload is a NAMED group. It was Groups[1], which still resolves correctly (.NET numbers
    # unnamed groups before named ones) -- but only by an ordering rule no reader should have to know,
    # now that $sigil contributes a named group of its own.
    # EVERY LINE'S BLANKED FORM, COMPUTED ONCE (BACKLOG #1379 class two). This used to be computed
    # inline in the emit loop below; it is hoisted because each segment now also carries the blanked
    # text of the lines BEFORE it, and recomputing that per segment would run Remove-QuotedSpans a
    # quadratic number of times on a long command. Same function, same argument, same result.
    #
    # A quoted PROGRAM path must keep its git token -- `"C:\Program Files\Git\bin\git.exe" checkout
    # main` is a real spelling and blanking it wholesale would be a false NEGATIVE. That collapse
    # happens INSIDE Remove-QuotedSpans, on a span the scan already owns.
    #
    # IT USED TO BE TWO ORDERED REGEXES AT THE EMIT SITE, DOUBLE QUOTES FIRST, AND THAT WAS A LIVE
    # FAIL-OPEN OF THE EXACT SHAPE THIS SCAN EXISTS TO CLOSE. Running before the scan, they could pair
    # a quote with a distant `/git"` ACROSS a gated command and replace the whole middle with a bare
    # token -- verb and arguments gone, nothing left for any rule to match. Ownership cannot be decided
    # by a regex that has no idea which quote opened first, which is the same sentence this file
    # already wrote about the blanking order.
    $scans = @($lines | ForEach-Object { Remove-QuotedSpans $_ $Convention })

    # THE EXTRACTION MUST AGREE WITH THE BLANKING ABOUT WHERE THE ARGUMENT ENDS
    # (BACKLOG #1229 residual, third round). `[^"]*` is escape-BLIND: it stops at the first
    # quote, INCLUDING an escaped one. Once Remove-QuotedSpans became escape-AWARE, the two
    # disagreed -- and the inner code was never re-scanned:
    #
    #     bash -c "bash -c \\"git -C <governed> reset --hard\\""
    #     extraction got:  `bash -c \\`   -- truncated at the escaped quote, no verb
    #     blanking removed: the whole span     -- so nothing reached any rule  -> ALLOW
    #
    # MEASURED: main DENY x3, the escape-aware fix ALLOW x3, and the control (same nesting,
    # NO escape) DENY on both -- so the trigger is the ESCAPE, not the nesting. The inner
    # command really runs: `bash -c "bash -c \\"expr 111 \\* 3\\""` prints 333.
    #
    # ON MAIN THE TWO AGREED BY ACCIDENT, both being escape-blind, which left the verb visible
    # OUTSIDE the span. Making one side escape-aware removed the accident without replacing it.
    # This is why a host flag alone cannot close it: the failing host is BASH, where the escape
    # is real and honouring it is correct.
    #
    # DERIVED FROM Get-EscapeChar RATHER THAN SPELLED OUT (residual, fifth round). Three literal
    # patterns used to stand here, one per convention -- correct, and a second copy of the escape
    # table 500 lines from the first. Round 3 above is what that costs when the copies drift, so the
    # copy is removed instead of being watched: this pattern is now UNABLE to disagree with the
    # scanner, rather than merely observed to agree. Verified byte-identical to the three literals it
    # replaces, all four conventions.
    #
    # The SINGLE-quoted arm stays escape-blind on purpose, on BOTH hosts: sh gives the backslash no
    # special meaning inside a single-quoted word and a PowerShell single-quoted string is fully
    # literal, which is the same asymmetry Remove-QuotedSpans keeps.
    #
    # HOISTED OUT OF THE PER-LINE LOOP: it depends only on $Convention, a parameter.
    $extractEsc = Get-EscapeChar $Convention
    $dqCode = if ($extractEsc -eq [char]0) {
        '(?<code>[^"]*)'
    } else {
        $e = [regex]::Escape($extractEsc)
        "(?<code>(?:${e}.|[^`"${e}])*)"
    }

    $inner = @()
    # THE PRIOR ACCUMULATOR. `Prior` is the BLANKED text of everything that RAN BEFORE this segment, in
    # textual order -- the state rule 3c reads a carried environment variable out of. It is blanked
    # rather than raw for exactly the reason $ownGitDir is read off the scan: an assignment inside a
    # commit message or an alias VALUE is data, not code, and must not configure anything.
    $priorForLine = ""
    for ($li = 0; $li -lt $lines.Count; $li++) {
        $ln = $lines[$li]
        # WHICH ARM MATCHED IS RECORDED, because only the double-quoted one can carry an outer escape.
        # A single-quoted word is fully literal on BOTH hosts, so its payload already IS what the
        # interpreter receives and re-decoding it would corrupt a legitimate backslash or backtick.
        foreach ($spec in @(
            @{ Pat = "(?i)(?:^|\s)$flagThenSep`"$dqCode`""; Escaped = $true }
            @{ Pat = "(?i)(?:^|\s)$flagThenSep'(?<code>[^']*)'"; Escaped = $false }
        )) {
            foreach ($m in [regex]::Matches($ln, $spec.Pat)) {
                # WHO OWNS THIS FLAG DECIDES BOTH QUESTIONS -- whether to recurse at all, and under
                # WHICH ESCAPE CONVENTION (BACKLOG #1229 residual, fourth round). `(?:^|\s)` consumes
                # the separator, so $m.Index lands on the whitespace before the flag and the text left
                # of it is the command segment that owns it.
                $owner = Get-FlagOwner $ln.Substring(0, $m.Index)
                # A PROGRAM THAT DOES NOT EXECUTE ITS ARGUMENT GETS NO RECURSION. The span then falls
                # through to the blanking below as the ordinary quoted data it is.
                #
                # THE DISCLOSED COST, in the same shape as this file's other owner-ruled weakenings:
                # `myrunner -c '<gated>'` -- an unknown program with a -c flag -- goes DENY to ALLOW,
                # and if such a program IS an interpreter that is a fail-open. It is the same class as
                # the 18 interpreter spellings the flag pattern already misses, and the old catch was
                # accidental rather than designed, but it is a deliberate move against origin/main.
                if ($owner -eq 'none') { continue }
                # THE CONVENTION MUST COME FROM THE INTERPRETER, NOT THE OUTER TOOL NAME, and that was
                # a live fail-open. The convention is decided once from the tool name at each call
                # site, so a Bash tool call invoking pwsh applied POSIX backslash rules to a PowerShell
                # payload; the span straddled `C:\Temp\` and swallowed the gated command between it and
                # a later quote. MEASURED to really run, with a payload that COMPUTES (marker 333):
                #     pwsh -Command '$d = "C:\Temp\" ; git -C <governed> reset --hard ; ...'   ALLOW
                # and the same for `pwsh -c` and `powershell -Command`. The IDENTICAL payload text
                # under `bash -c` is INERT on this host (bash reports an unterminated quote), so the
                # ALLOW there is CORRECT -- the same characters have opposite right answers depending
                # on which interpreter receives them, which is why one flag for the whole line cannot
                # express it.
                #
                # `$owner` IS PASSED THROUGH WHOLE rather than collapsed to a bool, which is the fifth
                # round's change here. It used to become `Posix = ($owner -eq 'posix')`, and that bool
                # could say only "sh" or "not sh" -- so a `pwsh` payload and a `cmd` payload arrived
                # identical, and PowerShell's own backtick escape had nowhere to live.
                #
                # The EXTRACTION regex above keeps the OUTER convention on purpose: it is parsing the
                # OUTER command line's quoting, and that line really is the outer host's.
                #
                # A PAYLOAD INHERITS THE PARENT'S ENVIRONMENT, so its Prior is the outer text that ran
                # before it: every earlier line, plus this line up to the flag. Blanked here for the
                # same reason the lines are, and `$m.Index` is an index into `$ln` -- both RAW -- so no
                # index crosses between a raw string and a blanked one.
                $inner += [pscustomobject]@{
                    Text    = $m.Groups['code'].Value
                    Conv    = $owner
                    Escaped = [bool]$spec.Escaped
                    Prior   = $priorForLine + (Remove-QuotedSpans $ln.Substring(0, $m.Index) $Convention)
                }
            }
        }
        # APPENDED AFTER the line is processed, so `Prior` never includes the line it belongs to.
        $priorForLine += $scans[$li] + "`n"
    }

    # RAW LINES FIRST, then payloads -- the order is not cosmetic. Rule 3 records the FIRST
    # verb-bearing segment it sees, so putting extracted payloads last keeps a recursed line from
    # outranking a gated command written plainly on a raw line.
    $prior = ""
    for ($li = 0; $li -lt $lines.Count; $li++) {
        # The blanking itself is hoisted to $scans above; the note on WHY it is a single ordered pass
        # lives there with the call.
        [pscustomobject]@{ Raw = $lines[$li]; Scan = $scans[$li]; Prior = $prior; Conv = $Convention }
        $prior += $scans[$li] + "`n"
    }

    # Each extracted payload carries ITS OWN convention, taken from the interpreter that was matched
    # rather than from the tool name at the call site. See the note at the extraction above.
    foreach ($item in $inner) {
        # A PAYLOAD HOLDING A NEWLINE comes only from the second view: a physical line has none. It is
        # split into logical lines under the INTERPRETER's convention, so `bash -c '<code>'` spanning
        # lines is scanned statement by statement, with its own comments and heredocs modelled.
        if ($item.Text.Contains("`n")) {
            $pp = $item.Prior
            foreach ($piece in @(Split-LogicalLines $item.Text $item.Conv)) {
                if (-not $piece.Trim()) { continue }
                $ps = Remove-QuotedSpans $piece $item.Conv
                [pscustomobject]@{ Raw = $piece; Scan = $ps; Prior = $pp; Conv = $item.Conv }
                $pp += $ps + "`n"
            }
            continue
        }
        $s = Remove-QuotedSpans $item.Text $item.Conv
        [pscustomobject]@{ Raw = $item.Text; Scan = $s; Prior = $item.Prior; Conv = $item.Conv }
    }

    # =================================================================================================
    # THE SAME PAYLOAD AGAIN, IN THE ENCODING ITS INTERPRETER ACTUALLY RECEIVES
    # (BACKLOG #1229 residual, SIXTH round -- a fail-open THE FIFTH ROUND'S OWN FIX INTRODUCED).
    #
    # THE DEFECT. The loop above scans the extracted text under the INNER interpreter's convention,
    # but that text is still in the OUTER host's encoding -- so the same characters get read twice,
    # under two different conventions, and the pairing shifts. #1229's own straddle, one level in,
    # arriving through the door built to keep it out. MEASURED against gate copies hash-verified
    # byte-identical to `origin/main` and to the fifth round, cwd inside the governed repo, with the
    # middle statement pinned to whether it RUNS (an inert marker computing `set /a 111*3` -> 333):
    #
    #     cmd /c "`"git -C <governed> reset --hard`""   PowerShell tool   main DENY  round5 ALLOW  RUNS
    #     cmd /k "`"git -C <governed> reset --hard`""   PowerShell tool   main DENY  round5 ALLOW  RUNS
    #     cmd /c "git -C <governed> reset --hard"       no backtick, ctl  main DENY  round5 DENY
    #     git -C <governed> reset --hard                positive control  main DENY  round5 DENY
    #
    # TWO STEPS ARE NEEDED AND NEITHER IS ENOUGH ALONE, measured: decoding leaves `"git -C <governed>
    # reset --hard"`, which the scanner then blanks as an ordinary quoted span; unwrapping without
    # decoding finds a BACKTICK in first position and does nothing.
    #
    # THIS IS AN EXTRA VIEW, NOT A REPLACEMENT, AND THAT IS THE WHOLE SAFETY ARGUMENT. Decoding IN
    # PLACE is the tidier change and it is REFUTED: it re-opens round 3's nested `bash -c "bash -c
    # \"<gated>\""` (DENY -> ALLOW), because this function recurses ONE level and the round-3 DENY
    # depends on the escaped text staying visible at this level. Two new fail-opens, measured, for a
    # change that reads as a correction. Adding a segment cannot do that: every rule here reaches a
    # segment through a `continue`-or-deny loop, so an extra segment can only ADD a deny. Appended
    # AFTER every existing segment, so rule 3's first-verb-wins bookkeeping sees exactly what it saw.
    #
    # SCOPED TO `cmd` BECAUSE THAT IS WHAT WAS MEASURED. `Get-FlagOwner` answers `cmd` for cmd and
    # wsl alike; the wrapper rule is cmd.exe's, so for wsl this view is an over-approximation, which
    # is the harmless direction. Do NOT widen it to the other conventions on the strength of this
    # note -- no probe here separates them, and widening a security control by analogy is how the
    # rounds above happened.
    # =================================================================================================
    foreach ($item in $inner) {
        if (-not $item.Escaped -or $item.Conv -ne 'cmd') { continue }
        $unwrapped = Remove-CmdWrapperQuotes (Remove-EscapeChars $item.Text $Convention)
        if ($unwrapped -ceq $item.Text) { continue }
        [pscustomobject]@{ Raw = $unwrapped; Scan = (Remove-QuotedSpans $unwrapped $item.Conv); Conv = $item.Conv }
    }

    # =================================================================================================
    # THE SECOND VIEW: THE SAME COMMAND, SPLIT INTO LOGICAL LINES (BACKLOG #1429).
    #
    # THE DEFECT. The split above is per PHYSICAL line, so a quoted span crossing a newline is an
    # unterminated quote on one line and a stray quote on the next. A gated command on a line holding
    # the CLOSING quote of one such span and the OPENING quote of the next was blanked by those two
    # quotes pairing across it. MEASURED on the gate before this change, and every middle statement
    # RUNS (`expr 111 \* 3` and `111*3` print 333):
    #
    #     echo 'a<NL>b' ; git -C <governed> checkout main ; echo 'c<NL>d'    Bash tool    ALLOW
    #     echo "a<NL>b" ; ... the same with double quotes                     Bash tool    ALLOW
    #     Write-Output 'a<NL>b' ; git -C <governed> reset --hard ; ...       PowerShell   ALLOW
    #     Write-Output "a<NL>b" ; ... the same with double quotes             PowerShell   ALLOW
    #
    # All four DENY with this view. So do the same straddle after a comment, a heredoc or a here-string
    # carrying a stray quote, inside a heredoc fed to bash, and inside a multi-line interpreter argument.
    #
    # APPENDED AFTER EVERY EXISTING SEGMENT, AND ADDITIVE, for the reason the cmd view above gives:
    # every rule reaches a segment through a continue-or-deny loop, and rule 3's first-verb bookkeeping
    # sees exactly what it saw. So a place where Split-LogicalLines models the shell WRONGLY can cost a
    # missed straddle or a false deny here, and never a deny the per-line view already had -- with ONE
    # fenced exception, the data-heredoc bodies blanked near the top of this function (BACKLOG #1072).
    #
    # ONLY WHEN IT CAN DIFFER. A single-line command, one with no quote character at all, or one whose
    # logical lines are its physical lines would repeat the view above for nothing, on a hook that runs
    # on every tool call. With no quote there is no span to cross a newline, so nothing to straddle.
    #
    # AND NOT PAST 100,000 CHARACTERS. The view is linear, but its constant is a PowerShell loop, and a
    # hook killed by its timeout lets the command through (NOT for the shell entry: see THE SHELL
    # ENTRY'S TIMEOUT near the top). Measured on a 63 KB single line of closed
    # substitutions: 2.0 s before this view, 4.7 s with it. Above the cap the command gets exactly the
    # per-line reading it had before #1429 -- the straddle stays open there, and only there.
    # =================================================================================================
    if ($null -eq $LogicalLines -and $lines.Count -gt 1 -and $folded.Length -le 100000 -and
        $folded.IndexOfAny([char[]]"'`"") -ge 0) {
        if ($null -eq $logical) { $logical = @(Split-LogicalLines $folded $Convention) }
        if (($logical -join [char]0) -cne ($physicalLines -join [char]0)) {
            Get-SegmentView $Cmd $Convention -LogicalLines $logical
        }
    }
}

# A PARSE FAILURE IS RECORDED, NOT ALLOWED. It used to exit 0, which let through any payload
# ConvertFrom-Json refuses -- for one, PowerShell 7 throws on keys that differ only by case, so a
# tool_input carrying both `subagent_type` and `SUBAGENT_TYPE` reached no rule at all. The deny waits
# for the allowlist below, so the kill switch still turns the gate off. It also comes before any cwd
# or path is known, so it fires in every session while anything is governed. Not -AsHashtable: it
# accepts such keys, but every read in this file is written for a PSCustomObject (member access,
# `.PSObject.Properties` in rule 2), and a hashtable answers both differently. Empty stdin and a bare
# `null` parse to nothing without an error and still exit 0 here: they carry no tool call to judge.
$hook = $null
$hookText = ""
$hookUnparseable = $false
# UTF-8 BYTES FIRST, [Console]::In ONLY WHEN THEY ARE EMPTY. Claude Code writes UTF-8, and
# [Console]::In decodes with the console code page, which a hook child does not choose: one started
# from this box's Bash tool reads cp437 and decodes U+00E9 as two characters (measured 2026-10-21), so
# a non-ASCII primary never matched its allowlist entry. On a double-byte page (cp932, cp936, cp950) a
# lead byte also swallows the next `\`, so a valid payload stops parsing, and the parse deny below
# would refuse every such call in every session.
# The fallback is for shell-guard-dispatch.ps1, which runs this gate in-process: it has already read
# stdin to the end and hands the payload over through [Console]::SetIn, so the byte read finds EOF
# and returns nothing. Reading only the bytes there allowed every Bash and PowerShell call (measured:
# tests/test_shell_guard_dispatch.py went red). ON THAT PATH THE TEXT IS ONLY AS GOOD AS THE
# DISPATCHER'S OWN READ: while it reads through [Console]::In, a dispatched call whose payload
# carries non-ASCII text, on a console whose page is not UTF-8, still meets the defects above.
# A byte read that throws is denied below, not retried through [Console]::In. Run alone, that
# reader would decode only what the failed read left behind. Dispatched, it would hold the whole
# payload, but nothing here tells the two paths apart, so a throw denies on both.
# Read-CcxHookInput in _hookinput.ps1 is the same byte read for other hooks; this one is inlined
# because only this file is installed, and it differs on purpose in the fallback and the deny. It
# has no time bound, as [Console]::In had none: a bound needs a verdict for a read that times out.
$hookParseError = ""
$hookRead = $false
try {
    if ([Console]::IsInputRedirected) {
        $hookText = [System.IO.StreamReader]::new(
            [Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false)).ReadToEnd()
    }
    if (-not $hookText) { $hookText = [Console]::In.ReadToEnd() }
    $hookRead = $true
    $hook = $hookText | ConvertFrom-Json -ErrorAction Stop
} catch {
    $hookUnparseable = $true
    # A fixed class for the receipt, never the message: the message can quote the payload.
    $m = "$($_.Exception.Message)"
    $hookParseError = if (-not $hookRead) { "read-failed" }
                      elseif ($m -match 'different casing') { "case-duplicate-key" }
                      elseif ($m -match 'empty string') { "empty-key" }
                      elseif ($m -match '(?i)depth') { "depth" }
                      else { "other" }
}
if (-not $hookUnparseable -and -not $hook) { exit 0 }

# The allowlist doubles as the kill switch: no file, no entries => nothing is governed.
# Each root keeps BOTH forms: a casefolded/slash-normalized one to compare against (Windows paths are
# case-insensitive), and the operator's original spelling to quote back in the deny message -- a message
# that shouts `c:\users\<you>\...` at you looks broken even though the match is correct.
#
# ONE LIST PER PATH FORM (BACKLOG #5454): Set-PathForm swaps $roots between them, so a rule judging under
# the lexical form compares against the roots exactly as the pre-#5454 gate built them. The gate is OFF
# only when BOTH lists are empty; a root only one form resolves still governs under that form.
$rootEntries = @(
    Get-Content -LiteralPath $ReposFile -ErrorAction SilentlyContinue |
        Where-Object { $_ -and -not $_.TrimStart().StartsWith("#") } |
        ForEach-Object { $_.Trim() }
)
$rootsFolded = @(
    foreach ($raw in $rootEntries) {
        $cmp = Get-ComparablePath $raw
        if ($cmp) { [pscustomobject]@{ Compare = $cmp; Display = $raw.TrimEnd('\', '/') } }
    }
)
$rootsLexical = @(
    foreach ($raw in $rootEntries) {
        $cmp = Get-ComparablePathLexical $raw
        if ($cmp) { [pscustomobject]@{ Compare = $cmp; Display = $raw.TrimEnd('\', '/') } }
    }
)
Set-PathForm $false
if ($rootsFolded.Count -eq 0 -and $rootsLexical.Count -eq 0) { exit 0 }

if ($hookUnparseable) {
    # No tool name, cwd or path is known here, so the message names none. The receipt carries the
    # error's class and the input's length: enough to tell one payload shape from many, and nothing
    # the payload says.
    Write-Deny -Rule "parse" -Detail "unparseable-input class=$hookParseError length=$($hookText.Length)" -Reason @"
BLOCKED: the worktree gate could not parse this tool call's hook input as JSON, or could not read
it. It cannot tell whether the call is governed, so it does not allow it.

PowerShell's JSON parser refuses at least these shapes in a tool input:
  * two keys that differ only by case, such as subagent_type and SUBAGENT_TYPE;
  * a key that is an empty string;
  * nesting deeper than 1024 levels.
If the input has one of them, retry with each key spelled once and none empty. Otherwise, or if the
retry is blocked too, STOP and tell the user. Do not route around this.
"@
}

# EVERY GIT CALL THIS HOOK MAKES IS A READ, AND INVOKE-GITREAD CACHES ITS ANSWER (BACKLOG #5655 step 3
# review). Get-AddedCommandReadings hands rules 3c, 3d, 3 and 3b up to fourteen strings (eleven before
# its three joined and environment readings, BACKLOG #5588, #5655), and each pass
# asked git again what an earlier pass had asked: a hoisted string carries the command's earlier lines,
# so their invocations were resolved once per hoist. Its COST note has the measured times. The cache is
# keyed by the argument list, with the one fold below, and it keeps the output lines and the exit code,
# which it puts back in $LASTEXITCODE, so a caller reads what the git call would have given it. The
# rule for a failed answer is in the function's note. The hook runs before the tool call, so nothing
# it judges has run yet; another process could still change the repository during the run. A kept
# answer hides such a change from later asks, which uncached calls would have seen: a kept success,
# and a failure replayed in the rewritten pass, for example a mapped drive that reconnects mid-run.
$gitReadCache = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
# The rewritten pass's own failures, replayed only in that pass; Invoke-GitRead's note says why.
$gitReadRewrittenFailures = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
# Which of the shell rules' two passes is running: 'given' or 'rewritten'. Set by the pass loop.
$script:gitReadPass = 'given'
function Invoke-GitRead([object[]]$GitArgs) {
    # A $null argument is dropped, as `& git -C $null ...` drops it; a [string[]] parameter would turn it
    # into an empty argument, which git reads differently.
    $GitArgs = @($GitArgs | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    # On Windows `C:/x` and `C:\x` name one directory, and rule 3b's Test-WorktreeHijack asks about a
    # `-C` path in both spellings, the raw one and the rooted one, so the key folds the slashes of that
    # one argument. The call itself keeps the spelling.
    $keyArgs = $GitArgs.Clone()
    if ($IsWindows) {
        for ($k = 0; $k -lt $keyArgs.Count - 1; $k++) {
            if ($keyArgs[$k] -ceq '-C') { $keyArgs[$k + 1] = $keyArgs[$k + 1].Replace('/', '\') }
        }
    }
    $key = $keyArgs -join [char]0
    # WHAT IS KEPT. A success, an exit code of 0 with at least one output line (which may be blank),
    # is kept for the run. This function keeps no failure in the given pass: a failure, or an answer
    # with no line, is asked again on every ask there, as with no cache and as origin/main asked it
    # (Lander hold of 2026-11-24; a .NET directory check that once kept some failures also reads false
    # on an unreachable network path), so one spawn that failed under load does not stand for a later ask there
    # that could read the answer and deny. In the rewritten pass a failure is asked on that pass's
    # first ask of the question and replayed for the rest of that pass, which runs to the end of the
    # hook, because each hoist carries the
    # lines before it and asking on every ask there cost too much (the COST note has the times;
    # Manager decision of 2026-11-24 under the owner's instruction of 2026-11-23). So a question the
    # given pass asked gets one more ask, and a question only the rewritten pass asks gets ONE ask in
    # all: one spawn that fails under load there stands for the rest of the pass. That pass can only
    # add a refusal, so the replay removes no deny origin/main made, but it can lose a deny the
    # rewritten readings add: review round 296da1aba2 measured `echo $(git -C <wt> checkout <b>)`
    # from outside, with its one `rev-parse --verify` ask failing, ALLOWED here and DENIED at
    # 2d729ea4eff, which asked twice. A kept success is replayed where an uncached ask could have
    # failed instead.
    $hit = $null
    if ($gitReadCache.TryGetValue($key, [ref]$hit)) {
        $global:LASTEXITCODE = $hit.Code
        return $hit.Out
    }
    if ($script:gitReadPass -eq 'rewritten' -and $gitReadRewrittenFailures.TryGetValue($key, [ref]$hit)) {
        $global:LASTEXITCODE = $hit.Code
        return $hit.Out
    }
    $out = @(& git @GitArgs 2>$null)
    $code = $LASTEXITCODE
    $keep = $code -eq 0 -and $out.Count -gt 0
    if ($keep) { $gitReadCache[$key] = [pscustomobject]@{ Out = $out; Code = $code } }
    elseif ($script:gitReadPass -eq 'rewritten') { $gitReadRewrittenFailures[$key] = [pscustomobject]@{ Out = $out; Code = $code } }
    $global:LASTEXITCODE = $code
    $out
}

# WHICH governed root does the SESSION belong to? Every other rule judges a PATH and takes its root from
# whatever matched. Rule 4 fires on the TOOL NAME alone and has no path to match, so it named $roots[0] --
# the FIRST allowlist entry, whichever repo the session was actually in (BACKLOG #1036). With one entry
# that is trivially right; with two it hands the reader a command in an unrelated checkout, which is worse
# than printing nothing because the path exists and the command runs.
#
# Two questions, in this order, because they answer different populations:
#   1. Is the cwd INSIDE a governed root, as a string? That covers the primary itself and every nested
#      .claude/worktrees/<x> beneath it. Deliberately NOT Test-Governed: that function EXEMPTS the nested
#      worktrees, correctly, because for a TREE SWAP a linked worktree is not the primary. The question
#      here is the opposite one -- "which repository is this session's" -- and a nested worktree's answer
#      to that is its primary.
#   2. Otherwise ask git which repository the cwd belongs to and match its COMMON dir, which is what
#      resolves a SIBLING worktree (<primary>-<name>): those live outside every root's path entirely.
#
# Returns $null when neither answers. THAT IS A RESULT, not a failure to be papered over with $roots[0]:
# the caller says plainly that it cannot tell, which is the only honest thing to print for a session
# standing outside every governed checkout.
function Get-SessionRoot([string]$CwdCmp, [string]$CwdRaw) {
    foreach ($r in $roots) {
        if ([string]::Equals($CwdCmp, $r.Compare, [System.StringComparison]::Ordinal) -or
            $CwdCmp.StartsWith("$($r.Compare)/", [System.StringComparison]::Ordinal)) { return $r }
    }
    if (-not $CwdRaw) { return $null }
    # RAW path, never the Get-ComparablePath form: that one is lowercased, and this file warns twice that
    # a lowercased path handed to `git -C` passes on Windows and misses the real directory on a
    # case-sensitive filesystem. Any git failure just means "no answer", which is $null.
    $common = "$(Invoke-GitRead @('-C', $CwdRaw, 'rev-parse', '--git-common-dir'))".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $common) { return $null }
    $commonCmp = Get-ComparablePath $common $CwdRaw
    if (-not $commonCmp) { return $null }
    foreach ($r in $roots) {
        if ([string]::Equals($commonCmp, $r.Compare, [System.StringComparison]::Ordinal) -or
            $commonCmp.StartsWith("$($r.Compare)/", [System.StringComparison]::Ordinal)) { return $r }
    }
    return $null
}

$tool   = [string]$hook.tool_name
$cwd    = Get-ComparablePath ([string]$hook.cwd)   # canonicalised: allowlist comparison only
$cwdRaw = [string]$hook.cwd                        # original case: for `git -C` in rule 3b

# ---------------------------------------------------------------------------------------------------
# Rule 4 -- deny the EnterWorktree tool. Relocating a LIVE session into a worktree re-files its
# transcript under the worktree's slug, so the conversation drops out of the window it was born in
# (measured: a 5,159-line transcript moved out, leaving a 103-byte stub). Open a FRESH session in the
# worktree instead; scripts\worktree\sessions.ps1 -Rehome recovers any session already relocated.
#
# Keys on the TOOL, not the cwd: relocation loses the chat wherever you start it, so once the gate is
# on (roots non-empty, guarded above) EnterWorktree is denied unconditionally. ExitWorktree is a safe
# keep and must NOT be caught. An earlier parse error was already denied (or exited 0 with the gate off),
# and only an exact tool match reaches Write-Deny.
#
# Expressed as `$tool -in @("EnterWorktree")` so tests/test_install_gate_wiring.py SEES this tool as
# handled -- rule 3 shipped dead once by implementing a rule with no matcher, and that tripwire exists to
# prevent exactly this.
#
# NB the matcher is OPT-IN (`install-gate.ps1 -EnterWorktreeGate`), so this rule does not fire on a bare
# install. That is deliberate and pinned by test_the_default_install_wires_rules_1_2_and_3_and_nothing_else
# plus OPT_IN_TOOLS in tests/test_gate_installed_parity.py -- turning it on is a decision, not a side
# effect of re-installing. Rationale: docs/SESSION-DRIFT-CONTROLS.md section 4.
# ---------------------------------------------------------------------------------------------------
if ($tool -in @("EnterWorktree")) {
    $sessionRoot = Get-SessionRoot $cwd $cwdRaw
    $rehome = if ($sessionRoot) {
        @"
  * If a session has already been relocated and vanished, recover it:
        pwsh -NoProfile -File $(Get-SafeForCommand $sessionRoot.Display -Suffix '\scripts\worktree\sessions.ps1') -Rehome <id-prefix>
"@
    }
    else {
        # SAY IT PLAINLY. Naming a repo here would be a guess dressed as an answer, and the reader cannot
        # tell the two apart -- the path would exist and the command would run, against the wrong clone.
        # No runnable command form is printed here ON PURPOSE. A `pwsh -NoProfile -File ...` line with a
        # placeholder root reads as an offer, and the reader's cheapest way to fill it in is to pick one
        # -- which is the guess this branch exists to refuse to make on their behalf.
        $rootLines = (($roots | ForEach-Object { "        $(Get-SafeForMessage $_.Display)" }) -join "`n")
        @"
  * If a session has already been relocated and vanished, scripts\worktree\sessions.ps1 -Rehome recovers
    it -- but this session's working directory ($(Get-SafeForMessage $cwdRaw)) is not inside a governed
    checkout and is not a worktree of one, so THIS GATE CANNOT TELL YOU WHICH CHECKOUT'S COPY TO RUN.
    The governed checkouts are:
$rootLines
    Ask the user which one the lost session belongs to, then run that checkout's copy from there.
"@
    }
    Write-Deny -Rule "4" -Detail "relocate-session" -Reason @"
BLOCKED: EnterWorktree relocates this live session into a worktree, which re-files its chat transcript
under the worktree's slug and drops it from THIS window's session list (nothing is deleted -- it just
stops appearing where you started). Do not relocate a running session.

Instead:
  * Open a NEW Claude Code window/session directly on the worktree and continue there.
$rehome
"@
}

# A worktree that git nests INSIDE the primary's path (.claude/worktrees/<name>, the first-party
# mechanism) is a legitimate worktree even though its path starts with the primary's. Never gate it.
#
# THE EXEMPTION NEEDS BOTH TESTS; "UNDER A ROOT" NEEDS EITHER. The culture and ordinal comparisons
# disagree in BOTH directions, measured under ICU. A culture comparison ignores zero-width and
# soft-hyphen characters, so alone it read `.claude/worktrees<U+200B>/x`, a directory inside the primary,
# as the exemption. A combining mark after a prefix makes the culture StartsWith false and the ordinal
# one true, so the ordinal test alone exempted `.claude/worktrees/<U+0301>x`, which origin/main denied.
# A match here ALLOWS, so the exemption holds only where both match. The governed test DENIES, so either
# match governs, and dropping either half loses a deny.
#
# THE EXEMPTION'S ORDINAL HALF COMPARES COMPOSED (NFC) FORMS. The culture test equates a decomposed
# spelling with a composed one, so `Re<U+0301>po` is governed under an allowlisted `R<U+00E9>po`. An
# ordinal test of the raw forms then refused every write into that spelling's nested worktrees: a false
# deny, aimed at exactly the trees isolated Builders write in. Composing adds no exemption origin/main
# lacked, because the culture half must match as well. Ordinal on this lowercased form is otherwise the
# closest the comparison gets to what the filesystem means (a case-sensitive filesystem still differs:
# `.claude/Worktrees/` folds onto the exemption).
#
# RULE 3b NO LONGER LEANS ON THE CULTURE HALF of the governed test: its own comparisons are
# ordinal, so without this half it would read a linked worktree at `<primary><U+200B>` as a linked
# worktree. THE HALF STAYS ANYWAY, because this function also answers rules 1 and 3: without it, a write
# into `<primary><U+200B>/x` and a `git clean` there, both denied today, are allowed (measured
# 2026-10-21). That is NOT a claim that those denies protect the primary: `<primary><U+200B>` is a
# different directory on NTFS and ext4. Dropping them would loosen the gate, which a change made for
# ordinal comparison must not do, so whether they earn their place is left open here.
#
# ORDINAL IS NOT "AT LEAST AS STRICT" FOR A PREFIX. Where a match ALLOWS, an ordinal Equals denies at
# least as much as the culture `-eq`, because only identical strings match it, and identical strings
# match the culture `-eq` too. An ordinal StartsWith gives no such guarantee: it matches `-<U+0301>x`
# against `-`, and the culture one does not. So the gate takes both readings, and denies if either
# denies, at least at the exemption here, class A's destination scan, rule 3d's victim scan and
# Test-VerbMovesHead's flag and comment tests. Other prefix tests still take one reading, at least
# rule 1b's ordinal coordination-root match and rule 3's cd-fallback lookahead, which this change did
# not touch and did not audit. Culture comparisons remain too, at least the deny-on-match ones such as
# rule 3d's governed test, rule 3c's `-eq` and class A's flag test. This is not a census.
function ConvertTo-ComposedForm([string]$Text) {
    # Text that is not valid UTF-16, such as a lone surrogate, throws. Its raw form is compared then,
    # which exempts nothing the culture half does not.
    try { return $Text.Normalize([System.Text.NormalizationForm]::FormC) } catch { return $Text }
}
function Test-Governed([string]$Candidate) {
    if (-not $Candidate) { return $null }
    $ord = [System.StringComparison]::Ordinal
    $composed = ConvertTo-ComposedForm $Candidate
    foreach ($root in $roots) {
        $c = $root.Compare
        # No ordinal Equals: an ordinal match there is always a culture `-eq` match too.
        if ($Candidate -eq $c -or $Candidate.StartsWith("$c/") -or $Candidate.StartsWith("$c/", $ord)) {
            $nested = "$c/.claude/worktrees/"
            if ($Candidate.StartsWith($nested) -and
                $composed.StartsWith((ConvertTo-ComposedForm $nested), $ord)) { return $null }
            return $root
        }
    }
    return $null
}

# Test-Governed of a RAW path under BOTH path forms (BACKLOG #5454): the governed root either form names,
# the lexical one first, or $null. A form that cannot resolve the path gives "" and Test-Governed "" is
# $null, so an unresolvable form never removes the other form's deny. Restores the caller's form.
function Test-GovernedEitherForm([string]$Path, [string]$Base) {
    $prior = [bool]$script:PathFormLexical
    $hit = $null
    foreach ($lexical in @($true, $false)) {
        Set-PathForm $lexical
        $hit = Test-Governed (Get-ComparablePath $Path $Base)
        if ($hit) { break }
    }
    # Restores the caller's form, so a call made inside another form loop does not switch it.
    Set-PathForm $prior
    $hit
}

# The COMMON DIR of a governed root, as a comparable path -- the object rule 3c actually governs
# (BACKLOG #1067). Empty when the root is not a repository, or is not a repository's TOP LEVEL: an
# allowlist entry may legitimately name a directory that merely CONTAINS checkouts, and a root that is a
# SUBDIRECTORY of some repo would otherwise report THAT repo's git dir and quietly govern all of it.
#
# Cached per path form because the roots cannot change within one invocation, a failed git call's
# empty answer included, as on origin/main. Neither choice errs one way: an empty answer sends
# Get-GovernedRootForCommon to its path test, which is wider for a root whose git dir sits under it
# and narrower for one whose git dir does not (a separate git dir, a linked worktree as a root).
# Asking again could therefore narrow a later segment's verdict, and keeping it can allow for the run
# (review rounds 04cd8e041a and 2c9e3d7a9b); this keeps main's behaviour. Rule
# 3c reaches here only once a disarm key is already present, so this is never on the ordinary path.
$rootCommonCache = @{}
function Get-RootCommonDirCmp($Root) {
    $key = $Root.Compare
    # Keyed by PATH FORM as well (BACKLOG #5454): the answer is a comparable path, so each form has its own.
    $cacheKey = "$([bool]$script:PathFormLexical)|$key"
    if ($rootCommonCache.ContainsKey($cacheKey)) { return $rootCommonCache[$cacheKey] }
    $value = ""
    # The RAW spelling, never the Compare form: that one is lowercased, and this file warns twice that a
    # lowercased path handed to `git -C` passes on Windows and misses the real directory on a
    # case-sensitive filesystem. Any git failure just means "no answer", which is the empty string.
    $where = $Root.Display
    $top = "$(Invoke-GitRead @('-C', $where, 'rev-parse', '--path-format=absolute', '--show-toplevel'))".Trim()
    # CULTURE, LEFT AS IT WAS. Ordinal here would send more roots to rule 3c's path test, which denies
    # more only while the root's git dir sits under it; a separate git dir breaks that, so the change
    # is not shown to deny at least as much. Git reports the toplevel of the directory it was handed,
    # so the two spellings differing by an ignorable character is not a shape this is known to meet.
    if ($LASTEXITCODE -eq 0 -and $top -and (Get-ComparablePath $top) -eq $key) {
        $common = "$(Invoke-GitRead @('-C', $where, 'rev-parse', '--path-format=absolute', '--git-common-dir'))".Trim()
        if ($LASTEXITCODE -eq 0 -and $common) { $value = Get-ComparablePath $common }
    }
    $rootCommonCache[$cacheKey] = $value
    return $value
}

# THE GOVERNED ROOT A REPOSITORY'S COMMON DIR BELONGS TO, or $null. Extracted from rule 3c's candidate
# chain, which calls it byte-identically, because rule 3c's ADDED READING (BACKLOG #5642, #5655) asks the
# same question of a second candidate list and a second copy is how two spellings of one fact drift.
#
# GOVERNANCE IS REPOSITORY IDENTITY, NOT A PATH PREFIX (BACKLOG #1067). This used to compare the TARGET's
# common dir against the root's WORKING TREE path, so any repository living anywhere UNDER a governed
# root inherited its governance -- including an independent clone vendored there, which shares nothing
# with it but its path. The refusal then went on to assert a shared .git directory that such a clone
# does not have, and a refusal which misdescribes what it blocked is exactly what teaches people to
# route around the gate; rule 3's own comment in this file records that having happened.
#
# Comparing against the ROOT'S OWN common dir keeps every case that must keep denying: the primary and
# each of its worktrees -- sibling, or nested under .claude/worktrees -- all answer the SAME common dir,
# so path shape stops being what decides it.
#
# EQUALITY-OR-UNDER, not equality alone, and that is the load-bearing half: a SUBMODULE's git dir is
# <root>/.git/modules/<name>, so the identity-only predicate the item warned about would have flipped
# submodules from DENY to ALLOW as a silent side effect of fixing the vendored case. Under-the-common-dir
# leaves them exactly where they were. Whether a submodule SHOULD be governed is its own decision,
# pinned by a test so that answering it has to be one.
#
# BOTH `-eq` BELOW STAY CULTURE. A match governs the config and so denies; an ordinal-only equality
# would stop matching a common dir that differs by an ignorable character, and allow a write this rule
# denies today. The prefix halves are ordinal already.
#
# SEVERAL SPELLINGS OF ONE ANSWER (BACKLOG #5454): Get-CommonDirAnswer hands over git's relative answer
# and its ABSOLUTE one, and a root that any of them names is the answer. The relative answer alone is the
# pre-#5454 question, so the added spelling can only add a deny.
function Get-GovernedRootForCommon([string[]]$CommonCmps) {
    foreach ($r in $roots) {
        $rootCommon = Get-RootCommonDirCmp $r
        foreach ($CommonCmp in $CommonCmps) {
            if (-not $rootCommon) {
                # The root is not a repository's top level, so there is no identity to compare and the
                # path test remains the only answer available. Unchanged deliberately: a root that merely
                # contains checkouts must not start failing OPEN on a shape it used to catch.
                if ($CommonCmp -eq $r.Compare -or
                    $CommonCmp.StartsWith("$($r.Compare)/", [System.StringComparison]::Ordinal)) { return $r }
                continue
            }
            if ($CommonCmp -eq $rootCommon -or
                $CommonCmp.StartsWith("$rootCommon/", [System.StringComparison]::Ordinal)) { return $r }
        }
    }
    $null
}

# git's answer to "which common dir does this directory belong to", as comparable paths, or $null where
# git does not answer. Cached per raw path, ORDINALLY (a PowerShell hashtable folds case, and two paths
# differing only by case are two directories on Linux), so rule 3c's added reading does not ask git
# again about a candidate its first chain already asked about (review round 3411eb8641).
#
# TWO SPELLINGS, in this order (BACKLOG #5454): git's own answer, which is relative (`.git`) from a
# primary and is resolved against the `-C` value as written, exactly as before; then the ABSOLUTE answer
# (`--path-format=absolute`, which Get-RootCommonDirCmp already asks for). That one is git's own
# resolution of the value, so it names the real repository through at least some device spellings that
# neither path form folds onto the drive (review round 1850f169 measured `\\?\X:\..\C:\<governed>` and
# `\\?\.\C:\<governed>`). The first answer is cached, a failed relative ask included, as on
# origin/main: rule 3c takes the first candidate that answers, so asking a failed candidate again could
# change which one answers first (review round 04cd8e041a). Two asks are made again, because each can
# only add a governed form, and so a deny (review round 2c9e3d7a9b): a failed ABSOLUTE ask, once the
# candidate has answered, since Get-GovernedRootForCommon takes a root any form names; and, under
# -Reask, which rule 3d passes, a failed relative ask, whose answer is handed to that caller and not
# kept, so rule 3c's view stays the first answer. Rule 3d tries every base and denies on any match.
# Neither re-ask runs in the call that made the first ask, and each goes through Invoke-GitRead, so
# it reaches git except at least where that function serves a kept success, or, in the rewritten
# pass, a question it already asked in that pass; its note says when. The comparable forms are
# built in the path form current at the call.
$commonDirAnswers = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
function Read-AbsoluteCommonDir([string]$CandRaw) {
    $absolute = "$(Invoke-GitRead @('-C', $CandRaw, 'rev-parse', '--path-format=absolute', '--git-common-dir'))".Trim()
    $(if ($LASTEXITCODE -eq 0) { $absolute } else { "" })
}
function Read-CommonDirFromGit([string]$CandRaw) {
    $common = "$(Invoke-GitRead @('-C', $CandRaw, 'rev-parse', '--git-common-dir'))".Trim()
    if ($LASTEXITCODE -ne 0 -or -not $common) { return $null }
    [pscustomobject]@{ Common = $common; Absolute = (Read-AbsoluteCommonDir $CandRaw) }
}
function Get-CommonDirAnswer([string]$CandRaw, [switch]$Reask) {
    # A call that has just asked does not ask again at once.
    $fresh = -not $commonDirAnswers.ContainsKey($CandRaw)
    if ($fresh) { $commonDirAnswers[$CandRaw] = Read-CommonDirFromGit $CandRaw }
    $answer = $commonDirAnswers[$CandRaw]
    if (-not $fresh) {
        if ($null -eq $answer) {
            if ($Reask) { $answer = Read-CommonDirFromGit $CandRaw }
        } elseif (-not $answer.Absolute) {
            $absolute = Read-AbsoluteCommonDir $CandRaw
            if ($absolute) { $answer.Absolute = $absolute }
        }
    }
    if ($null -eq $answer) { return $null }
    $forms = [System.Collections.Generic.List[string]]::new()
    $forms.Add([string](Get-ComparablePath $answer.Common $CandRaw))
    if ($answer.Absolute) { $forms.Add([string](Get-ComparablePath $answer.Absolute)) }
    , $forms.ToArray()
}

# The governed root of the FIRST candidate git answers on, or $null -- rule 3c's first-answer rule
# without the window fold its own chain carries. Used by rule 3c's added reading.
function Find-FirstAnsweringRoot([string[]]$Cands, [string]$CwdRaw) {
    foreach ($cand in $Cands) {
        $candRaw = Get-FullPathRaw $cand $CwdRaw
        if (-not $candRaw) { continue }
        $commonCmp = Get-CommonDirAnswer $candRaw
        if ($null -eq $commonCmp) { continue }
        return (Get-GovernedRootForCommon $commonCmp)
    }
    $null
}

# ---------------------------------------------------------------------------------------------------
# WHICH MECHANISM MADE THIS WORKTREE, AND WHICH ONE A REMEDY NAMES (BACKLOG #1038). This is the
# canonical statement. scripts/coord/occupancy.ps1, scripts/worktree/prune-merged.ps1 and the rule 3d
# comment below link here by this heading rather than restating it.
#
# At least two mechanisms make worktrees against one .git here, in two layouts, and both are live:
#   * scripts/worktree/new.ps1 anchors on the MAIN worktree, whichever checkout's copy runs
#     (BACKLOG #1894; it used to anchor its sibling on its own checkout). By default it makes a
#     SIBLING, <repo-parent>/<repo-name>-<Name>. spawn.ps1 calls it for that sibling form only. With
#     -Nested it makes <main worktree>/.claude/worktrees/<Name>. Either way it copies the
#     leak-gate token list, builds the .venv and holds the add lock. remove.ps1 has two removal
#     routes (vault BACKLOG #1017). -Name tears down only the sibling of the main worktree, or of the
#     checkout -RepoRoot names; a linked worktree's copy refuses -Name without -RepoRoot. -Path is the checked route: any registered linked worktree that is
#     NOT under .claude/worktrees. So a tree under .claude/worktrees has NO scripted teardown, except
#     a sibling an older new.ps1 made beside a linked worktree there, which -RepoRoot <that worktree>
#     -Name still reaches (see new.ps1's Show-NextSteps for why the rest are not reached).
#   * The Claude Code harness makes a NESTED one at <main worktree>/.claude/worktrees/<slug> --
#     `claude --worktree`, and a subagent's `isolation: worktree`. MEASURED 2026-09-30 for the second:
#     a subagent whose parent session sat in a nested tree still got its own tree under the MAIN
#     worktree, not under its parent's. It copies the gitignored files .worktreeinclude lists, which a
#     bare `git worktree add` does not.
# Other populations exist besides these (a bare `git worktree add`, scratch worktrees under a temp
# directory), so read the list as "at least". The same false premise, that new.ps1 made the nested
# layout, was once written independently in this file and in occupancy.ps1 (#1032).
#
# OWNER RULING 2026-09-30: rule 3b's remedy names the mechanism that made the READER'S OWN worktree --
# the harness path for a session in a nested .claude/worktrees tree, new.ps1 for a sibling. Manager
# decision, batch 184: the remedy is ALWAYS the PRIMARY checkout's new.ps1 -- never the reader's copy,
# which may be stale, mid-edit, or a public-fork branch's -- with -Nested added when the reader is
# nested, so the new tree lands at the harness path with the full setup.
#
# "THE READER IS NESTED" MEANS: the session cwd lies inside a worktree that the TARGET repository's own
# `git worktree list` registers, and that worktree is exactly <target primary>/.claude/worktrees/<x>.
# Asked of the list the caller already holds, so it costs no subprocess. A cwd in ANOTHER repository's
# nested tree, or in a directory under .claude/worktrees that git does not register, is not, and gets
# the plain sibling form -- a first draft keyed on the path shape alone and handed both of those a
# script from the wrong checkout.
#
# SCOPE: rule 3b class A's remedy only. Rule 3's "work in your own worktree" remedies still print the
# plain form to every reader. A subagent reader under `isolation: worktree` cannot run either form
# itself (its git is fenced to its own tree); it reports the line to its dispatcher instead.
#
# -Nested IS PRINTED ONLY WHEN THE PRIMARY'S new.ps1 DECLARES IT. The installed hook is decoupled from
# the checkout it names, so an older new.ps1 there would refuse the flag; the plain form is printed then.
#
# THIS BRANCHES THE REMEDY TEXT ONLY. No allow or deny decision reads it. Both forms run the primary's
# new.ps1; a misread costs a sibling where a nested tree was wanted, or the reverse.
function Get-OwnWorktreeRemedy([string]$CwdRaw, [object[]]$List, [string]$MainWt, [string]$GovDisplay,
                               [string]$Dest, [string]$DestSlug) {
    $nested = $false
    $cwdCmp = $(if ($CwdRaw) { Get-ComparablePath $CwdRaw } else { "" })
    if ($cwdCmp -and $MainWt) {
        # Longest registered worktree containing the cwd: the primary contains every nested tree, so
        # the innermost match is the reader's own.
        $best = ""
        foreach ($ln in $List) {
            if ("$ln" -notmatch '^worktree\s+(.+)$') { continue }
            $wt = Get-ComparablePath $Matches[1]
            if (-not $wt) { continue }
            if (([string]::Equals($cwdCmp, $wt, [System.StringComparison]::Ordinal) -or $cwdCmp.StartsWith("$wt/", [System.StringComparison]::Ordinal)) -and
                $wt.Length -gt $best.Length) { $best = $wt }
        }
        $prefix = "$MainWt/.claude/worktrees/"
        $nested = $best.StartsWith($prefix, [System.StringComparison]::Ordinal) -and
                  -not $best.Substring($prefix.Length).Contains('/')
    }
    # The PRIMARY, in the operator's own allowlist spelling. An allowlist entry that names a directory
    # merely CONTAINING checkouts never reaches here: rule 3 treats every checkout under it as that root
    # and denies first, which is why no main-worktree fallback is computed.
    $root = $GovDisplay
    # The installed hook is decoupled from the checkout it names: the primary's new.ps1 can predate
    # -Nested, and printing the flag then hands the reader a command that dies at parameter binding --
    # the #1032 defect. So the flag is printed only if that file declares it. One file read, deny path only.
    # FAILS CLOSED: the flag is printed only on a positive answer from PowerShell's own parser, which
    # reads the param block and so ignores a commented-out declaration. Any exception, a parse error,
    # or a missing file means no -Nested.
    if ($nested) {
        $declared = $false
        try {
            $newPs1 = Join-Path (Join-Path (Join-Path $root 'scripts') 'worktree') 'new.ps1'
            $tokens = $null
            $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($newPs1, [ref]$tokens, [ref]$parseErrors)
            if ($ast -and $ast.ParamBlock -and @($parseErrors).Count -eq 0) {
                $declared = @($ast.ParamBlock.Parameters |
                        Where-Object { $_.Name.VariablePath.UserPath -eq 'Nested' }).Count -gt 0
            }
        }
        catch { $declared = $false }
        $nested = $declared
    }
    $newHintQ = Get-SafeForCommand $root -Suffix '\scripts\worktree\new.ps1'
    if ($nested) {
        return @"
Your own worktree is nested under .claude/worktrees, where the Claude Code harness puts worktrees, so -Nested puts this one there too, with the token list and .venv a bare ``git worktree add`` would skip. -Branch is the git ref; -Name is only the DIRECTORY, which cannot contain '/':
        pwsh -NoProfile -File $newHintQ -Branch $(Get-SafeForCommand $Dest) -Name $(Get-SafeForCommand $DestSlug) -Nested
"@
    }
    @"
-Branch is the git ref; -Name is only the DIRECTORY, which cannot contain '/':
        pwsh -NoProfile -File $newHintQ -Branch $(Get-SafeForCommand $Dest) -Name $(Get-SafeForCommand $DestSlug)
"@
}

# Does <governed primary>\scripts\worktree\<Script> declare -<Parameter>? Rule 3d asks it of remove.ps1
# and Path, the checked removal route (vault BACKLOG #1017). The installed hook is decoupled from the
# checkout it names, so that script can predate the route, and printing the command then hands the
# reader a line that dies at parameter binding -- the #1032 defect. One file read, deny path only.
# FAILS CLOSED, the same way the -Nested probe in Get-OwnWorktreeRemedy does: $true only on a positive
# answer from PowerShell's own parser, which reads the param block and so ignores a commented-out
# declaration. A missing file, a parse error or any exception is $false. It cannot throw.
# IT IS A NAME PROBE, NOT A BEHAVIOUR PROBE: it says the line will bind, not what the script then checks.
# That -Nested probe is the same ten lines with new.ps1 and Nested written in. It is left alone here
# because it is rule 3b's and this change is rule 3d's text; it can call this function later.
function Test-ScriptDeclaresParameter([string]$GovDisplay, [string]$Script, [string]$Parameter) {
    try {
        $scriptPath = Join-Path (Join-Path (Join-Path $GovDisplay 'scripts') 'worktree') $Script
        $tokens = $null
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
        if ($ast -and $ast.ParamBlock -and @($parseErrors).Count -eq 0) {
            return (@($ast.ParamBlock.Parameters |
                        Where-Object { $_.Name.VariablePath.UserPath -eq $Parameter }).Count -gt 0)
        }
    }
    catch { }
    return $false
}

# Rule 3b -- MOVING THE HEAD of a LINKED WORKTREE that belongs to some other session. Rule 3 below
# protects only the shared PRIMARY; this protects every OTHER governed worktree from the move that
# actually happened here: a session with no worktree of its own ran `git checkout <a-branch>` inside
# somebody else's worktree, yanking that session's files onto a different branch mid-task. git permits
# it because its native guard only blocks a branch ALREADY checked out somewhere -- a "free" branch can
# be grabbed by any worktree.
#
# TWO CLASSES OF VERB, AND THEY ARE NOT INTERCHANGEABLE (BACKLOG #1359). This rule used to take its
# hand-off by verb and knew only two, so eight of rule 3's twelve that DO move a HEAD were never
# evaluated against a linked worktree at all: `git -C <somebody else's worktree> reset --hard main`
# was ALLOWED, and so were the `rebase` and fast-forward `merge` spellings of the same move.
#
#   CLASS A, THE BRANCH SWITCH ($hijackSwitchVerbs). Denied wherever the target is a governed linked
#   worktree, INCLUDING the session's own, because the gate cannot tell a worktree's rightful session
#   from a squatter (both stand in the same cwd) and a switch onto another in-flight branch is nearly
#   never what the owner wanted. Narrowed by the DESTINATION instead: only an existing local branch,
#   only one that is not already HEAD, and only one git would not have refused on its own.
#
#   CLASS B, THE HEAD MOVE AIMED FROM OUTSIDE ($hijackHeadMoveVerbs). Denied ONLY when the target tree
#   is not the tree this session is standing in. That asymmetry is the entire reason the classes are
#   separate: `git rebase main`, `git merge main` and `git reset --hard main` in your OWN worktree are
#   the most ordinary things a session does, and BACKLOG #308 already recorded what denying that exact
#   shape costs -- a block that depended on how the command was SPELLED rather than on what it touched.
#   No destination analysis here: the harm is aiming a HEAD-moving verb at another session's checkout,
#   and it is identical whether the destination is a branch, a tag, a raw SHA or absent.
#
# THE PER-VERB RULING over rule 3's twelve, one line each. The question asked of every verb: does it
# move the TARGET worktree's HEAD -- either which ref HEAD names, or which commit that ref names?
#   checkout     KEPT      class A. Repoints HEAD at another branch. The origin case.
#   switch       KEPT      class A. The same move, newer spelling.
#   reset        ADDED     class B. `--hard <ref>` repoints that worktree's branch and rewrites its files.
#   rebase       ADDED     class B. Rewrites that worktree's branch onto a new base; every SHA changes.
#   merge        ADDED     class B. A fast-forward moves the branch ref straight onto another branch.
#   cherry-pick  ADDED     class B. Commits onto that worktree's branch and edits its files.
#   revert       ADDED     class B. The same shape as cherry-pick: a new commit on that branch.
#   am           ADDED     class B. Applies a mailbox as commits, advancing that branch.
#   restore      EXCLUDED  Never moves HEAD. It is the pathspec case class A's `--` bail already allows.
#   stash        EXCLUDED  Never moves HEAD. It moves UNCOMMITTED work, which this rule never governed.
#   clean        EXCLUDED  Never moves HEAD. Deletes untracked files only.
#   apply        EXCLUDED  Never moves HEAD. Writes the working tree and index from a patch.
#
# THE FOUR EXCLUSIONS ARE NOT COVERED ANYWHERE ELSE, AND SAYING SO IS THE POINT. Rule 3 catches all
# twelve only at the PRIMARY, 3c governs `config`, 3d governs `worktree remove|move`. So `git -C
# <somebody else's worktree> clean -fdx` stays allowed, exactly as it was before this change. That is
# a stated residual on #1359 -- not coverage. A rule implying it guarded another session's uncommitted
# work would be a compensating control resting on a false premise.
#
# The rightful owner's escape hatch, for either class, is a PLAIN terminal (never gated) or a fresh
# worktree. Returns normally to ALLOW; calls Write-Deny (which exits) to block.
#
# KEEP EACH ASSIGNMENT BELOW ON ONE LINE. tests/test_worktree_gate.py rebuilds a PRE-FIX gate by
# rewriting the $hijackHeadMoveVerbs line to an empty array, which is how the fail-open direction of
# this change is MEASURED (BACKLOG #1229) rather than asserted.
$hijackSwitchVerbs = @("checkout", "switch")
$hijackHeadMoveVerbs = @("reset", "rebase", "merge", "cherry-pick", "revert", "am")
# Class A's destination scan reads its arguments both ways; see the scan.
$destCmps = @([System.StringComparison]::Ordinal, [System.StringComparison]::CurrentCulture)
function Test-WorktreeHijack([string]$Verb, [string]$Cmd, [string]$WtRaw, [string]$CwdRaw) {
    $isSwitch = $hijackSwitchVerbs -contains $Verb
    $isHeadMove = $hijackHeadMoveVerbs -contains $Verb
    if (-not ($isSwitch -or $isHeadMove)) { return }

    # $WtRaw is resolved ONCE by rule 3 (Get-GitTargetCandidatesRaw) and handed down, so the two rules
    # cannot disagree about which tree a command acts on -- they used to have separate parsers, and a real
    # tree swap fell into the gap between them. It is the RAW (original-case) path, which every `git -C`
    # below MUST use: a Get-ComparablePath value is lowercased, and on a case-sensitive filesystem
    # (Linux CI) `git -C /tmp/.../primary-wt` misses the real `.../Primary-wt` and the rule fails open.
    if (-not $WtRaw) { return }
    $wtRaw = $WtRaw

    # CLASS A ONLY, and the guard is the point: every bail below reads a DESTINATION REF, which is what
    # narrows a branch switch. Class B has no destination to read -- `git reset --hard` with no argument
    # and `git rebase --abort` both move the target worktree's HEAD -- so running these bails for it
    # would allow exactly the shapes it exists to catch.
    $dests = @()
    if ($isSwitch) {
        # Everything AFTER the first verb, up to the next command separator (so `git checkout x && ...`
        # does not drag the next command's tokens in). Parsing args here -- not the whole command -- keeps
        # git's pre-verb `-C`/`-c` globals from being read as checkout's `-b` / switch's `-c`.
        $after = ($Cmd -replace ('(?s)^.*?\b' + [regex]::Escape($Verb) + '\b'), '')
        $after = ($after -split '(?:&&|\|\||;|\|)', 2)[0]

        # Not a branch switch onto an existing branch? Leave it alone.
        #   `--` with a pathspec after it -> file restore (`git checkout -- f`, `git checkout r -- f`)
        #   -b/-B (checkout) / -c/-C (switch) AFTER the verb -> creating a branch, not moving onto one
        # THE `--` BAIL ASKS Test-VerbMovesHead, which says no only for checkout with a pathspec after
        # the `--`. It used to bail on any `--`, so `git -C <victim> checkout free-branch --` and `git
        # -C <victim> switch -- free-branch`, both branch switches in real git, were allowed.
        if ($after -cmatch '(^|\s)--(\s|$)' -and -not (Test-VerbMovesHead $Verb $after)) { return }
        if ($after -cmatch '(^|\s)-[bBcC](?=\s|$)') { return }

        # The destination ref = first positional (non-flag) token after the verb, UNDER EACH READING.
        # A skip here can end in an allow, and the readings skip different tokens: the culture
        # StartsWith skipped `<U+00AD>-feat`, a branch, as a flag, and the ordinal one skips
        # `-<U+0301>x`, which origin/main took for the destination. Each candidate is judged below,
        # and the first that would be denied is. The flag test below stays culture: there a match denies.
        # A QUOTED FLAG IS A FLAG TOO: the shell strips the quotes, so `checkout "--detach" <b>` detaches
        # onto <b>. Reading the raw token took `--detach` for the destination, which is no branch, and
        # allowed it. The unquoted reading is ADDED, not swapped in, so no candidate is lost.
        foreach ($cmp in $destCmps) {
            foreach ($unquote in @($false, $true)) {
                foreach ($tok in @($after -split '\s+' | Where-Object { $_ })) {
                    $cand = $tok.Trim('"', "'")
                    if ($(if ($unquote) { $cand } else { $tok }).StartsWith('-', $cmp)) { continue }
                    if ($cand -and -not @($dests | Where-Object {
                                [string]::Equals($_, $cand, [System.StringComparison]::Ordinal) })) { $dests += $cand }
                    break
                }
            }
        }
        if ($dests.Count -eq 0) { return }
    }

    # Classify $wtRaw against git itself (robust for BOTH nested .claude/worktrees and sibling
    # worktrees): find the MAIN worktree of whatever repo it belongs to; act only if that main worktree
    # is a governed primary AND $wtRaw is a DIFFERENT (linked) worktree of it. All git calls take the RAW
    # path; only the results are canonicalised for comparison. Any git failure -> fail open.
    $list = @(Invoke-GitRead @('-C', $wtRaw, 'worktree', 'list', '--porcelain'))
    if ($LASTEXITCODE -ne 0 -or $list.Count -eq 0) { return }
    $mainLine = $list | Where-Object { $_ -match '^worktree ' } | Select-Object -First 1
    if (-not $mainLine) { return }
    $mainWt = Get-ComparablePath ($mainLine -replace '^worktree\s+', '')
    $gov = Test-Governed $mainWt
    if (-not $gov) { return }                                     # repo's main tree isn't governed

    $selfTopRaw = "$(Invoke-GitRead @('-C', $wtRaw, 'rev-parse', '--show-toplevel'))".Trim()
    $selfTop = Get-ComparablePath $selfTopRaw
    if (-not $selfTop -or [string]::Equals($selfTop, $mainWt, [System.StringComparison]::Ordinal)) { return }        # $wtRaw IS the primary -- Rule 3 owns it

    if ($isHeadMove) {
        # CLASS B. The target is a governed LINKED worktree; the only remaining question is whether it is
        # the tree THIS SESSION is standing in. If it is, this is a session doing its own ordinary work
        # and must be allowed -- see the class note above for why that is not a judgement call.
        #
        # RESOLVED THROUGH GIT, NOT BY COMPARING THE TWO PATH STRINGS. A session's cwd is routinely a
        # SUBDIRECTORY of its worktree (`<wt>/scripts`), and a string comparison calls that a different
        # tree -- which would deny every session that happened to have stepped into a subdirectory. Both
        # sides therefore go through `rev-parse --show-toplevel` and are compared as toplevels.
        #
        # RAW path into `git -C`, never the Get-ComparablePath form: this file warns three times that a
        # lowercased path passes on Windows and misses the real directory on a case-sensitive filesystem.
        #
        # FAILS OPEN, and the residual is stated rather than implied: if the session's own toplevel does
        # not resolve -- no cwd in the payload, a cwd outside any repository, any git failure -- this
        # returns and allows. Treating an unresolved cwd as "therefore not the owner" would deny on a
        # transient git failure, which is the BACKLOG #308 false positive arriving through a new door.
        # What it leaves open is a session standing outside every repository reaching into a worktree
        # with a class B verb; that is narrower than the hole this rule closes, and it is not new.
        if (-not $CwdRaw) { return }
        $ownTopRaw = "$(Invoke-GitRead @('-C', $CwdRaw, 'rev-parse', '--show-toplevel'))".Trim()
        if ($LASTEXITCODE -ne 0 -or -not $ownTopRaw) { return }
        # ORDINAL, because a match ALLOWS. A culture `-eq` ignores a soft hyphen or a zero-width
        # character, so a session in `<p>-wt1` read `<p>-wt1<U+00AD>`, another session's worktree, as
        # its own and was allowed `reset --hard` into it. The same holds for the primary test above.
        if ([string]::Equals((Get-ComparablePath $ownTopRaw), $selfTop, [System.StringComparison]::Ordinal)) { return }   # the session's OWN worktree

        $head = "$(Invoke-GitRead @('-C', $wtRaw, 'rev-parse', '--abbrev-ref', 'HEAD'))".Trim()
        # EVERY interpolation goes through one of the two helpers, chosen ONLY by whether the value lands
        # in PROSE or in a COMMAND (BACKLOG #1040/#1076) -- the same discipline the class A message keeps,
        # and for the same reason: the branch name below is ATTACKER-CHOSEN from a public fork.
        #
        # NO `new.ps1` LINE HERE, unlike class A, and that is deliberate. Class A knows a real destination
        # branch to hand `-Branch`; class B does not, and the only ref it holds is the branch the VICTIM
        # worktree has checked out -- for which `new.ps1` would die with "already checked out at ...".
        # That is the unrunnable-remediation defect of #1032/#1035, so the bullet is omitted rather than
        # filled with a placeholder the reader would have to guess at.
        #
        # THE FIRST BULLET TEACHES A ROUTE, NOT A KEY (BACKLOG #1874 step 3, answered DO-NOT-BUILD).
        # The item asked this class to key on occupancy evidence instead of cwd. An adversarial review
        # found no safe signal. session_id is shared by a Manager and its subagents, and reused across
        # launches. A creator stamp breaks when a Manager moves its own Builder's tree. So the logic
        # keeps its cwd keying, and the text teaches a route this gate already allows.
        # tests/test_worktree_gate.py runs every printed `git` line through the gate and requires ALLOW.
        # The text names no stamp or record: anything a session could write, a session could forge.
        # The route commands carry no -C. The object store is shared, so they work from any worktree of
        # the repository, and an `isolation: worktree` agent may not aim git at another checkout.
        $selfTopQ = Get-SafeForCommand $selfTopRaw
        $verbMsg = Get-SafeForMessage $Verb
        $headMsg = Get-SafeForMessage $head
        Write-Deny -Rule "3b" -Detail "git $Verb -> $selfTopRaw" -Reason @"
BLOCKED: 'git $verbMsg' would move the HEAD of a LINKED WORKTREE ($(Get-SafeForMessage $selfTopRaw)) that this session is not standing in.

That worktree belongs to another session, which is building on '$headMsg' right now. 'git $verbMsg' repoints
what that session's branch names and rewrites every file under it mid-task -- silently. Nothing in git
refuses this: its only worktree guard blocks a second CHECKOUT of a live branch, and a HEAD-moving verb
aimed at a worktree from outside never trips it. It is a worktree of $(Get-SafeForMessage $gov.Display).

What to do instead:
  * To COMBINE branches -- a wave, a batch -- compose the result in git's object store, then give it a
    NEW worktree. None of these moves any worktree's HEAD, so this gate allows every one, from any
    worktree of this repository:
      1. Fetch, then resolve every ref ONCE to a SHA. Use only those SHAs below: a ref read twice can
         move between the reads, and the commit would then record parents that do not match its tree.
        git fetch origin
        git rev-parse origin/main origin/<branch>
         The first SHA is <base>. Each branch's SHA is its <b>.
      2. Per branch, merge in the object store and read the EXIT CODE:
        git merge-tree --write-tree <base> <b>
         Exit 0: <tree> is the first line of its output. Exit 1 with CONFLICT lines: leave that item
         out of this wave, send it back to a Builder, and continue with the rest from the same <base>.
         Any other failure (an unknown SHA, exit 128) is an error to fix, not a conflict.
      3. Commit the tree. commit-tree runs no hooks, so the checks in step 4 stand in for them:
        git commit-tree <tree> -p <base> -p <b> -m 'merge <branch>'
         The SHA it prints is the next <base>. Repeat step 2 for each branch.
      4. Make a worktree on the last commit, <tip>. Run ensure-venv.ps1 and the checks there, then push:
        git worktree add --detach <new path> <tip>
        git push origin <tip>:refs/heads/<batch>
  * ONLY IF the directory you are standing in is YOUR OWN working tree: drop the `-C` (or the `cd`)
    that aims this command at that directory, and run it where you stand. A subagent whose cwd is its
    PARENT's worktree is NOT in that case, and running it there moves the parent's branch. Use the
    route above, or report back to whoever dispatched you.
  * If you dispatch Builder subagents, do it from YOUR OWN worktree (rule 2 refuses a dispatch from the
    primary) and with ``isolation: worktree``. Each Builder's payload cwd is then its own tree, so a merge,
    rebase or reset there is its own work and this rule allows it.
  * To READ that worktree's branch without touching one file of it, use the plumbing:
        git -C $selfTopQ show $(Get-SafeForCommand $head -Suffix ':<path>')
        git -C $selfTopQ diff $(Get-SafeForCommand $head -Prefix 'HEAD..')
  * If you genuinely OWN that worktree and must do this, do it from a PLAIN terminal -- the gate governs
    agents, not you. Do not route around this with a shell script; that only hides the collision.
"@
        return
    }

    $head = "$(Invoke-GitRead @('-C', $wtRaw, 'rev-parse', '--abbrev-ref', 'HEAD'))".Trim()
    # `--` IS NOT A FLAG HERE: it ends the options and switches off no git guard, so `checkout <b>
    # --` onto a branch live elsewhere is refused by git exactly as `checkout <b>` is (measured). Ordinal,
    # so only `--` itself is excused. A QUOTED flag counts: `checkout <b> "--ignore-other-worktrees"`
    # switches off the guard as the bare one does.
    $hasFlag = @($after -split '\s+' | Where-Object {
            $u = $_.Trim('"', "'")
            $_ -and ($_.StartsWith('-') -or $u.StartsWith('-')) -and
                -not [string]::Equals($u, '--', [System.StringComparison]::Ordinal) }).Count -gt 0
    $denyDest = $null
    foreach ($dest in $dests) {
        # Only an EXISTING local branch, and only if it is not the branch we are already on (a no-op).
        $null = Invoke-GitRead @('-C', $wtRaw, 'rev-parse', '--verify', '--quiet', "refs/heads/$dest")
        if ($LASTEXITCODE -ne 0) { continue }
        # ORDINAL, here and in the checked-out-nowhere test below, because a match ALLOWS: a culture
        # comparison read the branch `fe<U+00AD>at` as the HEAD `feat`, and `ma<U+00AD>in` as the
        # primary's `main`, and let the switch onto another branch through.
        if ([string]::Equals($dest, $head, [System.StringComparison]::Ordinal)) { continue }

        # And only a branch that is checked out NOWHERE. The deny text below asserts exactly that ("git
        # allowed it because '$dest' was not checked out anywhere") -- an assertion this rule never actually
        # made, which is a compensating control resting on an unverified premise. Two things follow from
        # checking it. If the branch IS checked out somewhere, git's own guard refuses the switch without
        # us, so there is nothing to protect; and the remediation would print `new.ps1 -Branch $dest`, which
        # dies with "fatal: '$dest' is already checked out at ...". That is the same defect class this
        # remediation was just fixed for -- a printed command the receiving side rejects. `git checkout main`
        # from any linked worktree is the common shape. $list is the porcelain already read above.
        #
        # BUT ONLY WITH NO FLAGS AT ALL, and that is an ALLOWLIST on purpose. "git already refuses this" is
        # a claim about a CONFIGURATION, not about git: a guard you do not own can be switched off by its
        # own caller. Measured against a branch live in another worktree --
        #     checkout/switch <b>                        -> fatal, git refuses      (deferring is sound)
        #     checkout/switch --force / --discard-changes -> fatal                  (deferring is sound)
        #     checkout/switch --ignore-other-worktrees <b> -> SWITCHES              (guard disabled)
        #     checkout/switch --detach <b>, and -d <b>    -> SWITCHES               (never takes the lock,
        #                                                    but still swaps the other session's files)
        # -- and the dest scanner above skips '-'-prefixed tokens, so every one of those still resolves
        # $dest normally. A denylist was written twice here and was wrong twice: --detach was missed while
        # fixing --ignore-other-worktrees, and `-d` would have been missed while fixing --detach. Git may
        # add a third tomorrow and the gate would silently reopen. So: any flag present means DENY. The cost
        # is a needless deny on `git checkout --quiet main`, whose remediation line is then the imperfect
        # one; that is strictly better than a missed hijack, and unlike a flag list it does not decay.
        # $hasFlag is read above the loop, once for every candidate.
        $destLine = "branch refs/heads/" + $dest
        if (-not $hasFlag -and @($list | Where-Object {
                [string]::Equals([string]$_, $destLine, [System.StringComparison]::Ordinal) }).Count -gt 0) { continue }
        $denyDest = $dest
        break
    }
    if (-not $denyDest) { return }
    $dest = $denyDest

    $destSlug = ConvertTo-WorktreeSlug $dest
    # EVERY interpolation below goes through one of the two helpers, and which one depends ONLY on
    # whether the value lands in PROSE or in a COMMAND (BACKLOG #1040/#1076). No per-site reasoning about
    # a particular value being safe: that reasoning is what left line 477 bare one line under the fix for
    # line 475, and what left $destSlug bare beside a note explaining why it did not need care. A reader
    # auditing this block should find ZERO raw interpolations and never have to judge one.
    #
    # `git check-ref-format` accepts ';', '$', '|', '"', "'", a backtick, '&', '(' and ')' in a refname
    # (all measured exit 0), and the destination scanner above trims quotes only at the ENDS, so an
    # interior one survives. The refname is ATTACKER-CHOSEN from a public fork: `gh pr checkout`,
    # `git checkout --track` and `git fetch origin <ref>:<ref>` all create refs/heads/<their-name>.
    $ownRemedy = Get-OwnWorktreeRemedy $CwdRaw $list $mainWt $gov.Display $dest $destSlug
    $selfTopQ = Get-SafeForCommand $selfTopRaw
    $destMsg  = Get-SafeForMessage $dest
    Write-Deny -Rule "3b" -Detail "git $Verb -> $selfTopRaw" -Reason @"
BLOCKED: 'git $(Get-SafeForMessage $Verb) $destMsg' would switch a LINKED WORKTREE ($(Get-SafeForMessage $selfTopRaw)) onto the existing branch '$destMsg'.

That worktree belongs to another session, which is building on '$(Get-SafeForMessage $head)' right now. Switching it swaps every
file under that session mid-task -- silently -- and drags two sessions' work onto one branch. This is not
hypothetical: it is exactly the hijack that happened here. A session with no worktree of its own ran a
`git checkout` inside somebody else's worktree; git allowed it because '$destMsg' was not checked out anywhere.

What to do instead:
  * To BUILD on '$destMsg', give it its OWN worktree -- git then refuses an ORDINARY second checkout of
    that branch, which is the protection you actually want. That refusal is a DEFAULT, not a guarantee:
    measured, `worktree add --force` (and `-f`) check the same branch out again and succeed, and
    `checkout --ignore-other-worktrees` switches. It stops the ACCIDENT, not a determined bypass. The
    branch already EXISTS, so this REUSES it rather than forking. $ownRemedy
  * To READ '$destMsg' without touching any working tree, use the plumbing:
        git -C $selfTopQ show $(Get-SafeForCommand $dest -Suffix ':<path>')        git -C $selfTopQ diff $(Get-SafeForCommand $dest -Prefix 'HEAD..')
  * If you genuinely OWN this worktree and must switch it, do it from a PLAIN terminal -- the gate governs
    agents, not you. Do not route around this with a shell script; that only hides the collision.
"@
}

# ---------------------------------------------------------------------------------------------------
# Rule 2 -- dispatching a fan-out FROM the primary. Checked first: it is the cheapest place to stop a
# workflow that would otherwise burn 40 minutes and then report success while having written nothing.
#
# EXEMPT: a Task/Agent call whose tool_input has one key spelled exactly "subagent_type" and whose value
# is a string ORDINALLY equal to "web-fetch" or "claude-code-guide". Ordinal, not -ceq/-cin: PowerShell's
# culture comparison ignores zero-width, soft-hyphen and NUL characters, so "web-fetch" plus U+200B would
# match. The key is matched ordinally too, because a PSCustomObject property read is case-insensitive.
# Owner authorization 2026-10-21, for docs/AUTONOMY-PLAN.md section 6, item 1 (on branch autonomy-plan
# when this was written; its brief called it 6.1). Those two built-in types carry no shell AND no write tool (WebFetch; Glob/Grep/Read/
# WebFetch/WebSearch), so inheriting the primary's cwd cannot build or swap anything there, which is the
# harm this rule exists for. "No shell" alone is not the criterion: statusline-setup has none but has Edit.
# Everything else stays denied: Explore and Plan have Bash, and a shell write evades rule 1 outright;
# general-purpose, fork, a missing or non-string type, any other spelling of the two names, and every
# Workflow. RESIDUALS, at least: the match is on the NAME, not on the tool list, so an agent defined under
# either name with a shell or a write tool passes too, from any source that can define one (project or
# user agents, the --agents flag, an SDK host's agents option); and the premise rests on the vendor's
# current tool lists for these two types, which no test here pins.
# ---------------------------------------------------------------------------------------------------
if ($tool -in @("Task", "Agent", "Workflow")) {
    if ($tool -ne "Workflow") {
        $typeProps = @($hook.tool_input.PSObject.Properties |
            Where-Object { [string]::Equals($_.Name, "subagent_type", [StringComparison]::Ordinal) })
        # Assigned, never `$x = if (...) { ... }`: that form's pipeline output unrolls a one-element JSON
        # array into its bare string, which would then pass the type check below.
        $subagentType = $null
        if ($typeProps.Count -eq 1) { $subagentType = $typeProps[0].Value }
        if ($subagentType -is [string] -and
            ([string]::Equals($subagentType, "web-fetch", [StringComparison]::Ordinal) -or
             [string]::Equals($subagentType, "claude-code-guide", [StringComparison]::Ordinal))) {
            exit 0
        }
    }
    # Both path forms (BACKLOG #5454): Test-GovernedEitherForm.
    $root = Test-GovernedEitherForm ([string]$hook.cwd) ""
    if ($root) {
        $display = Get-SafeForMessage $root.Display
        Write-Deny -Rule "2" -Detail "dispatch $tool" -Reason @"
BLOCKED: this session is running in the SHARED PRIMARY checkout ($display), so it may not make
this dispatch. A subagent inherits this cwd, cannot create a worktree for itself, and its blocked edits do
not reliably surface back to you -- the fan-out would appear to succeed while writing nothing.

Create a worktree first, then dispatch from it:

    pwsh -NoProfile -File $(Get-SafeForCommand $root.Display -Suffix '\scripts\worktree\new.ps1') -Name <short-kebab-task-name>

That prints a worktree path. Ask the user to start the session there (or continue there yourself), then
re-dispatch. If you were only going to READ, do it directly -- reads are never blocked.
"@
    }
    exit 0
}

# HOW A git INVOCATION IS RECOGNISED, IN ONE PLACE (BACKLOG #1072). Rules 3, 3c and 3d each carried
# a byte-identical copy of this expression -- FIVE literals across THREE rules -- so a gap in the
# leading character class was a gap in all three at once, and closing it at one site would have left
# the other two open while looking fixed.
#
# THE LEADING CLASS INCLUDES A BACKTICK. A disarm write or a tree swap wrapped in backtick command
# substitution was ALLOWED, because the character immediately before git was not in the class and the
# token was never seen at all. Measured on the shipped gate at 58e710ad4: all three rules fail open on
# it while each rule's bare control denies. Thirteen other wrapper spellings already denied, so the
# wrapper story was thirteen of fourteen measured shapes and never "wrappers no longer hide git".
#
# WIDENING A CHARACTER CLASS CAN ONLY ADD MATCHES, SO THE RISK IS A FALSE DENY AND NEVER A NEW FAIL-
# OPEN. That is the opposite of the failure that got two earlier attempts at this file rejected: each
# replaced matching with something NARROWER than the regex it displaced, and every place the
# replacement was narrower became a hole. The narrowness that must survive here is pinned rather than
# argued -- a backticked ORDINARY config key, and a backticked git inside a single-quoted commit
# message, stay ALLOW. The double-quoted message was pinned ALLOW too until BACKLOG #5655 step 3, and
# is now pinned DENY on purpose: bash runs a backtick inside double quotes, and Get-AddedCommandReadings
# reads it (tests/test_worktree_gate_control_plane.py).
#
# AND A `{` (review of BACKLOG #5643). A PowerShell script block opening directly on git, `& {git
# ...}` or `. {git ...}`, had no recognised git token, so no rule saw it. Recognising the token is
# all this does: whether a rule then refuses the command depends on that rule reading the rest of it,
# and rule 3d's own limits are in its residual list.
#
# AND THE `.exe` SUFFIX IN ANY CASE (BACKLOG #5655 step 3). The rules match this case-sensitively, so
# `git.EXE reset --hard` and `git.EXE config core.hooksPath /nope` from the primary had no git token
# and were allowed, while `git.exe` denied. Windows runs git.exe for either spelling. Only the suffix
# is case-blind: the word itself stays `git`, so `GIT` is still not read here.
$gitInvocation = '(^|[\s;&|({''"\\/`])git(?i:\.exe)?["'']?(\s|$)'

# ---------------------------------------------------------------------------------------------------
# THE VERB SPLIT RULE 3 DID NOT HAVE (BACKLOG #1869). Which of rule 3's verbs MOVE THE HEAD of the
# repository they act on -- either which ref HEAD names, or which commit that ref names. It is the same
# question rule 3b's per-verb ruling asks, and it answers the same way, with two narrowings that are
# the whole reason this function reads arguments at all:
#
#   checkout            MOVES, unless a `--` follows the verb AND a pathspec follows the `--`.
#                       `checkout <ref> -- <path>` restores files and leaves HEAD where it was. A
#                       TRAILING `--` is not that: `checkout <branch> --` switches branches, measured
#                       against real git, so it moves HEAD.
#   switch              MOVES, in every spelling. It takes no pathspec, so its `--` only ends the
#                       options: `switch -- <branch>` switches, measured against real git. Reading it
#                       as checkout's restore let a repository token through, and let class A's `--`
#                       bail, which asks this function, pass a branch switch.
#   reset               MOVES ONLY WHEN IT NAMES A COMMIT, meaning a positional argument before any
#                       `--`. `reset --hard` with no argument rewrites the tree and index and leaves
#                       HEAD alone, and it MUST keep passing: withholding the repository token from rule
#                       3 exists precisely so that shape is not refused.
#   rebase, merge, cherry-pick, revert, am
#                       MOVE, in every spelling. No destination analysis, for class B's reason: the
#                       `--abort` forms move HEAD too.
#   restore, stash, clean, apply
#                       NEVER MOVE HEAD, so the repository token stays withheld from them.
#
# A RESET THAT NAMES A PATH IS READ AS NAMING A COMMIT. `reset HEAD f.txt` has a positional and is
# treated as a HEAD move. That is a false deny, in the safe direction, and it is kept on purpose:
# telling a commit from a path needs the repository, and a guess that errs toward ALLOW is the failure
# this file keeps paying for.
#
# $After is the BLANKED SCAN text that follows the verb the caller matched, so the arguments read are
# that invocation's own: a `--` inside a quoted commit message on an earlier command cannot decide. A
# quoted argument survives blanking as an empty quote pair, which still counts as a positional, so
# `reset --hard "main"` keeps its commit. A `#` token ends the arguments (a comment does not run), and
# a redirection is not an argument: `2>&1`, `>out.txt` and `> out.txt` are all dropped before counting.
#
# BOTH READINGS OF A PREFIX ARE TAKEN, and a HEAD move under either one wins. The ordinal StartsWith
# reads `-<U+0301>x` as a flag and `#<U+0301>x` as a comment; the culture one reads neither so, and
# reads `<U+00AD>-x` as a flag. A flag or a comment can withhold the repository token from rule 3, so
# either reading alone allows something the other denies (see the note above Test-Governed).
# ---------------------------------------------------------------------------------------------------
$headMoveCmps = @([System.StringComparison]::Ordinal, [System.StringComparison]::CurrentCulture)
function Test-VerbMovesHead([string]$Verb, [string]$After) {
    if ($Verb -in @("rebase", "merge", "cherry-pick", "revert", "am", "switch")) { return $true }
    if ($Verb -notin @("checkout", "reset")) { return $false }
    foreach ($cmp in $headMoveCmps) {
        if (Test-VerbMovesHeadAs $Verb $After $cmp) { return $true }
    }
    return $false
}

function Test-VerbMovesHeadAs([string]$Verb, [string]$After, [System.StringComparison]$Cmp) {
    $after = ($After -split '(?:&&|\|\||;|\|)', 2)[0]
    $toks = @()
    $skipNext = $false
    # A plain loop, not a pipeline over a slice: `$(...)` unrolls an empty slice to $null, and piping
    # $null into a filter runs it once on $null.
    foreach ($t in @($after -split '\s+')) {
        if (-not $t) { continue }
        if ($skipNext) { $skipNext = $false; continue }
        # $Cmp, here and below: the caller takes both readings, for the reason above the caller.
        if ($t.StartsWith('#', $Cmp)) { break }
        if ($t -match '^(\d*|&)[<>]') {
            # A bare operator (`>`, `2>`, `>>`) takes the NEXT token as its target.
            if ($t -match '^(\d*|&)[<>]+&?$') { $skipNext = $true }
            continue
        }
        $toks += $t
    }
    $dashDash = [array]::IndexOf($toks, '--')
    if ($Verb -ne "reset") {
        # A PATHSPEC MUST FOLLOW THE `--`, not merely a token. A lone `&` backgrounds the command, and
        # PowerShell's `*>`, `*>>` and `*>&1` redirect every stream; none reaches git, so `checkout <b>
        # -- &` and `checkout <b> -- *> $null` switch branches. They are dropped for this test only:
        # reset reads them as positionals below, and dropping them there would allow a reset this
        # function denies today.
        if ($dashDash -lt 0) { return $true }
        $skipTarget = $false
        for ($i = $dashDash + 1; $i -lt $toks.Count; $i++) {
            $p = $toks[$i]
            if ($skipTarget) { $skipTarget = $false; continue }
            if ([string]::Equals($p, '&', [System.StringComparison]::Ordinal)) { continue }
            if ($p -match '^\*[<>]') {
                if ($p -match '^\*[<>]+$') { $skipTarget = $true }
                continue
            }
            return $false
        }
        return $true
    }
    foreach ($t in $toks) {
        # ORDINAL in both readings: a match reads as moving no HEAD, a culture `-eq` read `<U+00AD>--`,
        # a valid branch name, as the `--` separator, and an ordinal Equals matches nothing it does not.
        if ([string]::Equals($t, '--', [System.StringComparison]::Ordinal)) { return $false }
        if (-not $t.StartsWith('-', $Cmp)) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------------------------------
# RULE 3d's VICTIM: the worktree argument of `git worktree remove|move`, under EVERY reading the gate
# cannot choose between, so the rule judges each and denies if any is governed. At least these:
#   * the first token that is not a flag under the ORDINAL StartsWith, which reads `<U+00AD>-x` as a
#     path and `-<U+0301>x` as a flag;
#   * the same under the CULTURE StartsWith that origin/main ran, which reads both the other way;
#   * THE TOKEN AFTER `--`, WHATEVER IT STARTS WITH. Git reads it as a path, so `git worktree remove --
#     "-<U+0301>/../../<victim>"` really removes the victim; the ordinal reading skipped it as a flag,
#     found no victim, and allowed it.
# A token that resolves to no worktree is passed over by the rule, so a spare candidate costs a git
# call and never an allow.
$victimCmps = @([System.StringComparison]::Ordinal, [System.StringComparison]::CurrentCulture)
function Get-WorktreeVictimTokens([string]$After) {
    # Read QUOTE-AWARE. Why is in the note at the rule's call; these two notes are on the pattern.
    # THE BARE ALTERNATIVE MUST STOP AT A QUOTE, and the first version of this scan did not. It
    # was `[^\s"''][^\s]*`, whose tail admits quote characters -- so `git worktree remove
    # <path>""` carried the trailing `""` into the token, `git -C` failed on it, and the rule
    # fell through to ALLOW. That is the EXACT fail-open this block exists to close,
    # reintroduced by its own fix: the `.Trim('"', "'")` being replaced had stripped them.
    # Measured across three gate versions to separate a regression from an inherited defect:
    # main DENY, parent DENY, this-before-the-correction ALLOW.
    #
    # AND THE FLAG SKIP MUST TEST THE CAPTURED VALUE, not the raw match text. `$m.Value` for a
    # QUOTED flag begins with the quote character, so `"--force"` was never skipped and became
    # the victim: `git worktree remove "--force" "<governed wt>"` ALLOWed, with the worktree
    # really destroyed when the command was run. That one is INHERITED -- it allows on main and
    # on the parent too -- but the note at the call claimed this scan was "validated against the flag",
    # and only the UNQUOTED spelling had been.
    $toks = @(foreach ($m in [regex]::Matches($After, '"(?<q>[^"]*)"|''(?<q>[^'']*)''|(?<q>[^\s"''][^\s"'']*)')) {
            $m.Groups['q'].Value
        })
    # GIT'S OWN READING FIRST -- the token after `--`, then the ordinal one, which matches git's byte
    # test -- because the rule denies on the first governed candidate, and its text then describes
    # the path git acts on rather than a spare.
    $found = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt ($toks.Count - 1); $i++) {
        if (-not [string]::Equals($toks[$i], '--', [System.StringComparison]::Ordinal)) { continue }
        if ($toks[$i + 1]) { $found.Add($toks[$i + 1]) }
        break
    }
    foreach ($cmp in $victimCmps) {
        foreach ($tok in $toks) {
            if (-not $tok) { continue }
            if ($tok.StartsWith('-', $cmp)) { continue }
            if (-not $found.Contains($tok)) { $found.Add($tok) }
            break
        }
    }
    return $found.ToArray()
}

# ---------------------------------------------------------------------------------------------------
# Rule 3 -- a git command that SWAPS THE PRIMARY'S WORKING TREE out from under the sessions standing
# in it. This is not a hypothetical: a sibling session ran `git checkout <its-branch>` in the shared
# primary and then detached HEAD, and every other session's files silently became a different commit's
# files. Rules 1 and 2 cannot see it -- a git command is a SHELL call, not an Edit, so no amount of
# tool-argument inspection catches it.
#
# Scoped tightly: only verbs that change WHICH COMMIT the primary's tree reflects, or that DISCARD work.
# Reads (status/log/diff/show/fetch/branch/worktree/rev-parse/...) are untouched, and so are commit/push/
# add and `pull` (a fast-forward of a clean tree is ordinary maintenance).
#
# THIS PARAGRAPH USED TO END "A worktree may switch its own branch freely -- only the SHARED primary
# is protected." THAT WAS TRUE WHEN WRITTEN, AND RULE 3b MADE IT FALSE. `Test-WorktreeHijack` also
# protects every OTHER governed worktree, against a narrower verb set: switching a LINKED worktree
# onto an ALREADY-EXISTING branch is denied. Creating a new branch there is not.
#
# THE FULL ACCOUNT IS docs/WORKTREE-GATE.md RULE 3b -- what is denied, what stays allowed, and the
# rightful owner's escape hatch. That document has been correct the whole time and even names this
# gap in as many words ("This closes the gap the old rule left open"). Only this header was stale,
# which is the worst place for it: a reader checking the code's own description of its scope.
#
# THE STALE SENTENCE IS QUOTED RATHER THAN DELETED because it did its damage, and a reader who
# remembers it needs to see it named as retired rather than silently absent. A session read it,
# told two peers only the primary was gated, and was corrected from source.
#
# CITED BY NAME, NEVER BY LINE. The report that surfaced this gave a line number for rule 3b and one
# for the dispatcher; both were accurate and neither survived the edit you are reading, because
# adding these paragraphs moved everything below them.
#
# NB this hook only exists INSIDE Claude Code. The operator's own terminal is never gated: this
# constrains agents, not the human, who remains the owner of the primary's HEAD.
# ---------------------------------------------------------------------------------------------------
if ($tool -in @("Bash", "PowerShell")) {
    $givenCmd = [string]$hook.tool_input.command
    if (-not $givenCmd) { exit 0 }
    # Rules 3c, 3d, 3 and 3b judge each of Get-AddedCommandReadings' strings, the command as given
    # first. The body below is dot-sourced, so the first pass runs in this scope exactly as it ran
    # inline; an allow inside it is a `return`, which ends that pass and starts the next. The rewrites
    # are computed only once the command as given is allowed. The body keeps its pre-#5655 indent so
    # this change does not rewrite every line of it.
    foreach ($pass in @('given', 'rewritten')) {
    $script:gitReadPass = $pass
    $passCmds = $(if ($pass -eq 'given') { , $givenCmd } else {
            @(Get-AddedCommandReadings $givenCmd (Get-HostConvention $tool) | Select-Object -Skip 1) })
    foreach ($cmd in @($passCmds)) { . {

    # -----------------------------------------------------------------------------------------------
    # Rule 3c -- a git CONFIG write that disarms the SHARED repository. `config` changes no tree, so the
    # verb list never saw it, and its blast radius is worse than a tree swap: all eight worktrees share
    # one `.git`, so `git config core.hooksPath /dev/null` run in ANY of them disables the ledger, claim
    # and leak commit gates for EVERY one at once. `-c core.hooksPath=` does it for a single command,
    # which is enough to slip one commit past them. `core.worktree`, `alias.*` and `include.path` are the
    # same class: they redirect what a later git command actually does.
    #
    # Deliberately narrow. Reads (`--get`, `--list`, ...) and every other key stay untouched -- this must
    # not become a general ban on configuring a repo, and `git config user.email` is ordinary setup.
    #
    # Unlike rules 1-3 this does NOT use Test-Governed, because its `.claude/worktrees/` exemption is
    # exactly wrong here: a linked worktree is not the primary, but its config write lands in the SHARED
    # config and harms every sibling. Ask git for the common dir instead, which catches nested worktrees,
    # sibling worktrees and the primary alike. Any git failure falls through to ALLOW.
    # -----------------------------------------------------------------------------------------------
    $dangerKeys = 'core\.hookspath|core\.worktree|alias\.[\w.-]+|include\.path|includeif\.'
    # The valueless read options rule 3c's read exemptions accept between `config` and the key
    # (BACKLOG #5588, #5589). Exact spellings only: an abbreviation is no read, and a value-taking
    # option is one only in $readValueOpts below.
    $readOpts = '--(?:get|get-all|get-regexp|local|global|system|worktree|includes|no-includes|null|name-only|show-origin|show-scope|all|show-names|bool|int|bool-or-int|path|expiry-date)|-z'
    # The list as it stood before #5589's added step, for a segment the scan may have misjoined (below).
    $readOptsBefore = '--(?:get|get-all|get-regexp|local|global|system|worktree|includes|no-includes|null|name-only|show-origin|show-scope)|-z'
    # ONE SHELL WORD THAT IS PLAIN TEXT IN BASH, POWERSHELL AND CMD: no quote, escape, sigil
    # (cmd's `%` and `^` included, since the scan reads `cmd /c` text too), glob, bracket, redirect,
    # comment or newline, and no leading `-` or `=`, so it cannot be an option or hide a second
    # command. Used for an option's value below and for a --get read's value pattern (BACKLOG #5589).
    $plainWord = '[A-Za-z0-9._/:+][A-Za-z0-9._/:+=-]*'
    # The read options that take a value, each with a plain-word value and spaces or tabs only, never
    # a CR, which PowerShell runs as a statement break (#8240 item 51). `--type` takes only its types.
    $readValueOpts = "--type(?:=|[ \t]+)(?:bool|int|bool-or-int|path|expiry-date|color)|(?:--default|--file)(?:=|[ \t]+)$plainWord|-f[ \t]+$plainWord"
    # EVERY DISARM ON A SEGMENT IS JUDGED, not only the first (review round 3411eb8641 on BACKLOG #5642,
    # #5655). The first match is judged first and exactly as before; each later one runs the same body,
    # whose every exit is a `continue` or a deny, so judging more matches can only add a deny.
    # `git config alias.lg log ; git -C '<primary>' config core.hooksPath /nope` was allowed, because the
    # harmless alias write was the only match this rule read.
    # Rule 3c's section patterns (#8240 item 48), built once; the note in the segment loop below says
    # what they read. An option may take one value (`--file <path>`). A rename's FIRST name is judged
    # for core, include and includeIf, and its second for those and alias. Removing the alias
    # section or renaming it away is not refused in general, though it can un-shadow a same-named
    # alias from another scope (at least global, system or an included file), which this gate does
    # not check. These patterns miss spellings, at least a first name holding `}`, `<`, `>` or an
    # escaped space.
    $secEnd = '(?=[\s|;&)}<>]|$)'
    $secWord = '[^\s|;&)}<>-][^\s|;&)}<>]*'
    $secOpt = "(?:\s+-[^\s|;&)}<>]*(?:\s+$secWord)??)*"
    $secIncl = "include$secEnd|includeif\.[^\s|;&)}<>]*"
    $secPatterns = foreach ($anchor in @('\bconfig\b[^|;&]*?\s', '(?<!\S)config\s(?:[^|;&]*?\s)?')) {
        "(?<via>$anchor(?:--rem[\w-]*|remove-section)$secOpt\s+)(?<key>core$secEnd|$secIncl)(?<rest>[^|;&]*)"
        "(?<via>$anchor(?:--ren[\w-]*|rename-section)$secOpt\s+)(?<key>core$secEnd|$secIncl)(?<rest>[^|;&]*)"
        "(?<via>$anchor(?:--ren[\w-]*|rename-section)$secOpt\s+$secWord$secOpt\s+)(?<key>(?:core|alias)$secEnd|$secIncl)(?<rest>[^|;&]*)"
    }
    $disarms = foreach ($seg in (Get-ScannableSegments $cmd (Get-HostConvention $tool))) {
        if ($seg.Scan -cnotmatch $gitInvocation) { continue }
        $first = $true
        # Where every match of the loop below starts, for the word-start loop after it.
        $taken = [System.Collections.Generic.List[int]]::new()
        # `--config-env` (BACKLOG #5588) is git's top-level `-c` with the value read from an environment
        # variable, in both spellings git accepts: `--config-env=<key>=<var>` and `--config-env <key>=<var>`.
        # It is an override like `-c`, so nothing after it is a read; the $viaConfig test below keeps it so.
        foreach ($m in [regex]::Matches($seg.Scan, "(?<via>--config-env(?:=|\s+)|\bconfig\b[^|;&]*?\s|-c\s+)(?<key>$dangerKeys)(?<rest>[^|;&]*)",
                                         [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            $taken.Add($m.Index)
            # A LATER match counts only where a git word owns it, with no true separator between them
            # (review round b62475f26d): `git config core.hooksPath ; grep -c alias.x f` is a read and a
            # grep. The first match is kept as it always was.
            if (-not $first) {
                $gw = Get-AnyGitWordBefore $seg.Scan $m.Index
                if ($gw -lt 0 -or (Test-TrueSeparatorIn $seg.Scan.Substring($gw, $m.Index - $gw))) { continue }
            }
            $first = $false
            [pscustomobject]@{ Seg = $seg; Dis = $m }
        }
        # A WHOLE SECTION ON THE DISARM LIST (#8240 item 48, under BACKLOG #5588). `--remove-section
        # core` drops core.hooksPath with the rest of `core`, and `--rename-section <x> core` makes every
        # `<x>.*` key a `core.*` one, so `git config x.hooksPath /nope` then a rename disarms the hooks
        # with no danger key ever written; both were ALLOWED on origin/main 2c5ee633840. git spells them
        # `--remove-section`/`--rename-section`, takes a unique prefix (`--rem`, `--ren`) and options in
        # any order, and since 2.46 also `remove-section`/`rename-section`. Removing `core`, `include`
        # or an `includeIf` section is judged, and a rename as the note on $secPatterns says. The section is
        # read as $badKey. Each match is judged only where a git word owns it, as a later match above
        # is, and AFTER every match above, so none of those loses its place as the first. The `config`
        # word is read both as `\bconfig\b` and as a word of its own; the next loop says why. Not read,
        # at least: a section name the scan blanks or splits, and an option that takes more than one value.
        $secSeen = [System.Collections.Generic.HashSet[int]]::new()
        foreach ($pat in $secPatterns) {
            foreach ($m in [regex]::Matches($seg.Scan, $pat, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
                if (-not $secSeen.Add($m.Index)) { continue }
                $gw = Get-AnyGitWordBefore $seg.Scan $m.Index
                if ($gw -lt 0 -or (Test-TrueSeparatorIn $seg.Scan.Substring($gw, $m.Index - $gw))) { continue }
                [pscustomobject]@{ Seg = $seg; Dis = $m }
            }
        }
        # A `config` WORD OF ITS OWN (#8240 item 50, under BACKLOG #5588). `\bconfig\b` above also
        # matches inside a word such as `-c foo.config=1`, and the match then starts there, so the
        # invocation's own window ends before a `-C` that follows it: `git -c foo.config=1 -C '<p>'
        # config core.hooksPath /nope` from outside was ALLOWED on origin/main 2c5ee633840. The same
        # disarm is matched again from a `config` that starts a word, and judged after the matches above
        # wherever no match of the first loop starts there, under the same owning-word test.
        foreach ($m in [regex]::Matches($seg.Scan, "(?<via>(?<!\S)config\s(?:[^|;&]*?\s)?)(?<key>$dangerKeys)(?<rest>[^|;&]*)",
                                         [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
            if ($taken.Contains($m.Index)) { continue }
            $gw = Get-AnyGitWordBefore $seg.Scan $m.Index
            if ($gw -lt 0 -or (Test-TrueSeparatorIn $seg.Scan.Substring($gw, $m.Index - $gw))) { continue }
            [pscustomobject]@{ Seg = $seg; Dis = $m }
        }
    }
    foreach ($disarm in @($disarms)) {
        $seg = $disarm.Seg
        # [regex]::Match RATHER THAN `-notmatch`, FOR ITS INDEX (BACKLOG #1065). The pattern STRING is
        # unchanged; what is new is that the rule can now ask WHERE on the line the disarm sits, which is
        # the whole basis of the owning-invocation test below.
        #
        # IGNORECASE IS PASSED EXPLICITLY AND IT IS THE ONE GENUINELY RISKY CHARACTER IN THIS CHANGE.
        # PowerShell's `-match` is case-INsensitive; [regex]::Match is case-SENSITIVE by default, and
        # every key in $dangerKeys is spelled lowercase -- so dropping this option would silently stop
        # matching `core.hooksPath` altogether. That is exactly the SILENT NARROWING that got the two
        # previous attempts at this rule rejected, and it would fail the rule's own positive control.
        #
        # It also removes a hazard rather than adding one: the note this replaces recorded that reading
        # $Matches after a second `-match` had already FAILED THIS RULE OPEN on its own positive control,
        # because `-match` replaces $Matches wholesale. A Match object cannot be clobbered that way.
        # The match is now one of [regex]::Matches, above, with the same pattern and the same option.
        $dis = $disarm.Dis
        if (-not $dis.Success) { continue }
        $badKey = $dis.Groups['key'].Value
        $rest = $dis.Groups['rest'].Value
        $via = $dis.Groups['via'].Value
        # ANCHORED AT THE START (BACKLOG #5588). The `config` alternative's via always begins with the
        # word; `--config-env ` also holds it, unanchored, and would have been granted the read exemptions.
        $viaConfig = $via -match '^config\b'
        # A READ IS RECOGNISED BY AN ALLOWLIST, NEVER BY THE ABSENCE OF A WRITE MODE (BACKLOG #5588,
        # #5589). `git config --unset <key>` names no value and still removes the key, so the bare-read
        # exemption below may not excuse it. A first fix listed git's write modes, and review measured
        # at least three ways a denylist leaks: git takes any unique prefix (`--unset-a`), the shell collapses
        # `\--unset` and `--""unset`, and $via starts at the FIRST `config` word on the line, which can
        # sit in a `-c foo.config=1` key or a `.../config/...` path, so an anchored `unset` test missed
        # `git -c foo.config=1 config unset <key>`. So the read exemptions apply only when every token
        # between `config` and the key is an exact read option -- an optional leading `get`
        # subcommand, then scope and display flags and the `--get` modes. Anything else, a write mode
        # included, is not a read here. That still denies some odd reads (an abbreviation, a quoted
        # option value). None of these tokens sets anything, and the few that take a value take one
        # plain word ($readValueOpts); what follows the key is $rest, judged below.
        # Spaces and tabs only between tokens: a CR there is a PowerShell statement break, and with the
        # value-taking options it would let a second statement start between `config` and the key.
        # A QUOTE JOINED TO THE TEXT AFTER IT IS READ TWO WAYS. The scan unmasks a quoted one-word
        # span (BACKLOG #1069) and joins it to what follows, but PowerShell ends a token that starts
        # with a quote at the closing quote: `-f ".git/config"--unset core.hooksPath` scans as one
        # `-f` value and runs as `-f .git/config --unset core.hooksPath` (review round 91d27d05d7).
        # On such a segment the readings #5589 added (the value-taking options, the added flags and
        # the multi-argument read) are not given, and the rule judges it as it did before them.
        $quoteJoined = $seg.Raw -match '["''][^"''\r\n]*["''][^\s|;&)]'
        $viaRead = $viaConfig -and $(if ($quoteJoined) { $via -cmatch "^config(?:[ \t]+get)?(?:[ \t]+(?:$readOptsBefore))*[ \t]+\z" }
                                     else { $via -cmatch "^config(?:[ \t]+get)?(?:[ \t]+(?:$readOpts|$readValueOpts))*[ \t]+\z" })
        # A --get MODE IN $via makes what follows the key a value PATTERN, never a value to store
        # (BACKLOG #5589; measured in tests/test_worktree_gate.py). A display flag alone does not:
        # real git stores `/nope` for `git config --show-names core.hooksPath /nope`.
        $viaGet = $viaRead -and -not $quoteJoined -and ($via -cmatch '(?:^|\s)--(?:get|get-all|get-regexp)(?=\s)')
        # For the refusal's wording only: a config-form disarm that is not the plain `config <key> <v>`
        # shape may REMOVE the key, so "setting" would misdescribe it. The wording can still misname a
        # refused read; see KNOWN WRONG REFUSAL TEXT under THE ADDED READINGS.
        $viaWrite = $viaConfig -and -not $viaRead -and ($via -cnotmatch '^config(?:\s+(?:--local|--global|--system|--worktree))*\s+$')
        # THE EXPLICIT READ FLAGS ARE NO LONGER TESTED ON THEIR OWN (BACKLOG #5589); see the block after
        # $ownCmdWin for the window that did, and why.
        # ...AND THE IMPLICIT ONE (BACKLOG #1306). `git config <key>` with NO VALUE AFTER IT assigns
        # nothing -- it is the bare read, and `--get` is merely its explicit spelling. Measured against
        # real git: bare `git config <key>` exits 1 on an unset key and stores nothing, while
        # `git config <key> <value>` stores. Denying the bare form told the caller "would change the
        # SHARED git configuration" about a command that changes nothing, and the same false statement
        # reached anyone documenting the rule.
        #
        # SCOPED TO THE `config` SUBCOMMAND ON PURPOSE -- DO NOT EXTEND IT TO `-c`. Measured on the same
        # git: `-c <key>` WITHOUT an `=` still injects the key for that command (the value arrives
        # empty), so absence-of-value there is not a read and an empty core.hooksPath is not obviously
        # inert. The two forms only look alike; `-c` keeps denying whatever follows it.
        #
        # `$rest` stops at the next `|;&` because those start a new command, so a trailing separator
        # cannot be mistaken for a value.
        if ($viaRead -and $rest -notmatch '\S') { continue }
        # THE MULTI-ARGUMENT READ (BACKLOG #5589): `git config --get <key> <pattern>`. $rest is split
        # the way both hosts split it only where that is unambiguous: spaces or tabs, then ONE plain
        # word ($plainWord), then spaces or tabs to the end. A sigil, substitution, redirect, CR, second
        # word or a quote the scan kept is not split here, so it stays denied; the note after
        # $ownCmdWin says why.
        if ($viaGet -and $rest -cmatch "^[ \t]+$plainWord[ \t]*\z") { continue }

        $at = [regex]::Match($seg.Raw, $gitInvocation)
        $pfx = $(if ($at.Success) { $seg.Raw.Substring(0, $at.Index) } else { "" })

        # ===============================================================================================
        # DOES THE DISARMING INVOCATION CARRY ITS OWN `-C`? (BACKLOG #1065)
        #
        # THE DEFECT. Get-GitTargetCandidatesRaw reads `-C` off the WHOLE line. This rule then took the
        # first candidate ALONE and treated "git exited non-zero on it" as ALLOW. So a `-C` belonging to a
        # quoted config VALUE, to a commit MESSAGE, or to a DIFFERENT git command in the same chain
        # silently became "the repository being configured", git rejected that token, and the rule fell
        # through. Five measured spellings, every one of which really disarms the shared config:
        #     git commit -C HEAD && git config <key> /nope
        #     git config <key> /nope && git commit -C HEAD
        #     git config <key> "/nope -C HEAD"
        #     git config alias.x "commit -C HEAD"
        #     git commit -m "use -C HEAD" && git config <key> /nope
        #
        # TWO MECHANISMS, NOT ONE, WHICH IS WHY THERE ARE TWO PARTS. Rows 3-5 are a `-C` read off the
        # UNBLANKED line; rows 1-2 are a `-C` that is genuinely on the line but belongs to another
        # command. The first needs the window test here; the second needs the candidate chain below.
        #
        # THE WINDOW IS AN ANCHOR, NOT A PARSE, and $seg.Scan is what makes it work. The owning git token
        # is the LAST one at or before the disarm; the span between them is the disarming invocation's own
        # flags. Scan has every QUOTED span blanked, so a `-C` inside a config value or a `-m` message is
        # not in that span at all, while `git -C "C:/Program Files/x" config ...` still shows its `-C`
        # because only the VALUE was blanked. NO INDEX EVER CROSSES BETWEEN Scan AND Raw: Remove-QuotedSpans
        # does not preserve length. $pfx above is still sliced from RAW; everything here lives in SCAN.
        #
        # WHAT IT CANNOT DO, stated because an anchor invites being read as a parser: it cannot tell which
        # of two `-C` tokens inside one span belongs to the config command. `git -C <bogus> -C <governed>
        # config <key> v` is decided by whichever ANSWERS first -- and both are tried, so that failure mode
        # is a DENY on the governed one, never an ALLOW.
        # ===============================================================================================
        $ownInv = Get-OwnInvocationWindow $seg.Scan $dis.Index
        $gitTokens = @($ownInv.GitTokens)
        $own = $ownInv.Own
        $ownEnd = $(if ($own) { [Math]::Min($own.Index + $own.Length, $dis.Index) } else { 0 })
        $ownWin = $(if ($ownEnd -lt $dis.Index) { $seg.Scan.Substring($ownEnd, $dis.Index - $ownEnd) } else { "" })
        # `-cmatch`: case-SENSITIVE, the same reading the resolver gives. git's lowercase `-c name=value`
        # is a config override and not a path, and reading it as one is how a real `-C` got shadowed once.
        $ownDashC = ($ownWin -cmatch (Get-GitDashCPresencePattern))

        # DOES THE DISARMING INVOCATION CARRY ITS OWN REPOSITORY TOKEN? Same question -AllTargets asks
        # about `-C`, and it has to be asked for the same reason: a `--git-dir` that is not this
        # command's is not this command's target.
        #
        # THE WINDOW STARTS AT THE SEPARATOR, NOT AT THE git TOKEN, because an environment assignment
        # PRECEDES the command: `GIT_DIR=<x> git config ...` puts the token BEFORE `git`, where $ownWin
        # cannot see it. So this window is [after the last separator at or before the owning git token,
        # the disarm) and it therefore covers both spellings.
        #
        # READ OFF $seg.Scan, WHICH IS WHAT MAKES IT CORRECT. Quoted spans are blanked there, so a
        # --git-dir inside an alias VALUE or a commit MESSAGE is not in the window at all. Reading the
        # RAW line instead is exactly the defect this replaces: it opened two holes
        # (`git config alias.zz "log --git-dir=<ungoverned>"` ALLOWED while the write landed in the
        # governed repo) and three false denies (a governed path merely MENTIONED in a comment, a
        # message, or an alias body). Both directions from one cause, which is the tell.
        $ownStart = $ownInv.Start
        $ownCmdWin = $ownInv.CmdWin
        $ownGitDir = ($ownCmdWin -match '(?:^|\s)(--git-dir[=\s]|GIT_DIR=)')

        # ===============================================================================================
        # A READ IS NOT A WRITE -- BUT IT HAS TO BE *THIS* INVOCATION'S READ (BACKLOG #1065).
        #
        # THE DEFECT, MEASURED, AND IT IS THIS ITEM'S CLASS WITH A DIFFERENT TOKEN. The explicit read
        # flags were matched against the WHOLE SEGMENT, so a read belonging to a NEIGHBOURING command
        # excused the write beside it:
        #
        #     git config <key> /nope                        DENY
        #     git config --list && git config <key> /nope   ALLOW   <- the same write
        #
        # Fifteen rows on `origin/main`, every disarm key this rule names by every cwd -- primary,
        # nested worktree, linked worktree. `git config --list` is an ordinary thing to run, so the
        # excusing token needs no more intent than the `-C HEAD` this item was filed about, and the
        # mechanism is identical: a token that belongs to a different command on the line decides the
        # rule. The banner records a REJECTED patch closing this shape; nothing shipped, so it was live.
        #
        # $ownCmdWin IS THE SAME WINDOW $ownGitDir ALREADY USES, deliberately, so there is one answer to
        # "what did the disarming invocation itself say" rather than two. It runs from the separator
        # before the owning git token to the disarm, which is where a read flag is actually written, and
        # `$rest` is appended for the trailing spelling. `git config --get <key>` is therefore excluded
        # exactly as before -- the flag is inside its own window -- and so is `git --no-pager config
        # --get <key>`, while the neighbouring read no longer reaches across the separator.
        #
        # REPLACED (BACKLOG #5589), because the window it read was wrong three ways:
        #   * `-c` and `--config-env` override the key for WHATEVER subcommand follows, so a read flag
        #     anywhere after them excused `git -c core.hooksPath=/x commit -m x --list`.
        #   * git config stops parsing options at the key, so a `--list` AFTER it is the value. Measured:
        #     `git config core.hooksPath --list` stores `--list`. $rest never holds a read flag.
        #   * $ownCmdWin ends where $via starts, at the `config` word, so the flag in `git config --get
        #     <key> <pattern>` was in neither half and that read was refused.
        #
        # THE MULTI-ARGUMENT READ EXEMPTION IS NARROW, AND TWO ATTEMPTS AT A WIDER ONE ARE WHY. Any text
        # after the key is $rest, and $rest is where a second command hides: a flag search excused
        # `--comment --get <key> v` (the `--get` is the comment's VALUE, and git stores v), a negated
        # `--show-origin`, and a write in a substitution; an allowlist over $via with a character
        # filter on $rest was then measured excusing a second PowerShell statement after a lone CR,
        # which neither the segment split nor $rest stops at. So the exemption above (BACKLOG #5589)
        # takes $rest only where both hosts split it the same way into exactly one word: spaces or
        # tabs, one $plainWord, which holds no quote, sigil, bracket, redirect or CR, and nothing
        # else. It needs every token of $via on the allowlist and a --get mode among them. A second
        # word stays DENIED, and so does a quoted pattern, except one the scan unmasks because it holds
        # one bare word (BACKLOG #1069) with a space or separator after its closing quote. A quote with
        # text right after it is read one way by the scan and another by PowerShell, so a segment
        # holding one gets none of #5589's added readings ($quoteJoined).
        # ===============================================================================================

        # ===============================================================================================
        # AND WHAT DID AN EARLIER STATEMENT OR LINE PUT IN THE ENVIRONMENT? (BACKLOG #1379 class two)
        #
        # THE WINDOW ABOVE CANNOT ANSWER THIS AND WIDENING IT WOULD NOT EITHER. It starts at the
        # separator before the owning git token, which is exactly where a PowerShell assignment STOPS
        # being visible: `$env:GIT_DIR=<x>; git config <key> v` puts the assignment in the previous
        # STATEMENT, and the across-a-newline spelling puts it in a previous SEGMENT. Measured on the
        # committed gate, all three PowerShell spellings ALLOWED -- same line, across a newline, and
        # through the Bash tool -- while the POSIX-spelled control on the same command DENIED.
        #
        # THE INPUT IS SCAN TEXT ONLY, and both halves are indices into a blanked string: `$seg.Prior`
        # is built from blanked lines, and `$dis.Index` is an offset into `$seg.Scan`. No index crosses
        # between Raw and Scan, which is the invariant the window above states.
        #
        # BOUNDED AT THE DISARM, so an assignment written AFTER the write cannot configure it. Without
        # that bound `git config <key> v; $env:GIT_DIR=<governed>/.git` would refuse and name a
        # repository the write had already missed.
        $carriedGitDir = Resolve-CarriedGitDir ($seg.Prior + $seg.Scan.Substring(0, $dis.Index))

        # THE CHDIR GUARD, AND ITS POSITION BOUND IS THE LOAD-BEARING HALF. $pfx is sliced at the FIRST git
        # token, so the resolver's own `cd` composer cannot see a chdir that appears AFTER it. Without this
        # guard `git commit -C HEAD && cd <ungoverned> && git config <key> v` denied and NAMED THE GOVERNED
        # PRIMARY while the write lands in the sibling -- a refusal that misdescribes what it blocked, which
        # is the #1085 defect over again.
        #
        # THE WINDOW ENDS AT THE DISARM, AND THE FIRST DRAFT OF THIS GUARD DID NOT. That draft searched
        # $seg.Raw from the first git token to the END OF THE SEGMENT, and adversarial measurement showed a
        # trailing `&& cd ..` -- a token that provably cannot change which repository the write already
        # landed in -- reverting EVERY closure this rule claims: 21 of 21 closed shapes back to ALLOW, and
        # `git config <key> "/nope cd -C HEAD"` too, because Raw shows the two letters inside the VALUE.
        # Bounded here to [first git token, disarm) and read off SCAN, both halves are answered: a chdir
        # after the write is out of the window, and a chdir inside a quoted value is blanked.
        #
        # THE VERB LIST IS AN ENUMERATION and CLAUDE.md section 11 is right about those. It is deliberately
        # WIDER than the resolver's own `cd|pushd`, because every extra verb only suppresses a FALLBACK
        # that did not exist before -- so a verb this list is missing costs an unclosed shape, never a new
        # hole, and a verb it has too many of costs nothing at all.
        $chdirVerbs = 'cd|chdir|pushd|popd|sl|set-location|push-location|pop-location'
        $firstGit = $(if ($gitTokens.Count -gt 0) { $gitTokens[0].Index + $gitTokens[0].Length } else { 0 })
        if ($firstGit -gt $dis.Index) { $firstGit = $dis.Index }
        $chdirWin = $seg.Scan.Substring($firstGit, $dis.Index - $firstGit)
        # Command position only: a separator (or a group opener) then the verb then whitespace. The window
        # never STARTS at a command -- position 0 is git's own first argument -- so `^` is not an anchor here.
        $chdirBefore = ($chdirWin -match "(?:[;&|(){}])\s*(?:$chdirVerbs)(?:\s|$)")
        # FOR BACKLOG #1446's ADJACENCY TEST, two more spans of the same SCAN string. $chdirToOwn runs
        # from the first git token to the OWNING one, and its tail must be the chdir; it is empty when
        # the owning token is the first, and empty declines. $ownLead runs from the separator before
        # the owning git token to that token, and must be blank; it is also empty when the owning token
        # sits right after a group opener, and there an empty lead PASSES.
        $chdirToOwn = $(if ($own -and $own.Index -ge $firstGit) { $seg.Scan.Substring($firstGit, $own.Index - $firstGit) } else { "" })
        $ownLead = $(if ($own -and $own.Index -gt $ownStart) { $seg.Scan.Substring($ownStart, $own.Index - $ownStart) } else { "" })

        # THE FALLBACK IS THE ONLY SUBTRACTIVE PIECE IN THIS CHANGE, and it subtracts from something that
        # did not exist before, so getting either guard wrong leaves a shape unclosed and cannot open one.
        $fallbackOk = (-not $ownDashC) -and (-not $chdirBefore)

        # ===============================================================================================
        # SUPPRESSING THE BASE IS NOT THE SAME AS KNOWING WHERE THE WRITE LANDS (BACKLOG #1065).
        #
        # THE DEFECT, MEASURED, AND IT REVERTS THIS RULE'S OWN HEADLINE CLOSURE WITH ONE ORDINARY TOKEN.
        # The guard above answers "a chdir happened, so the session cwd is no longer the answer" by
        # dropping the base candidate. But the resolver cannot follow that chdir either -- $pfx is sliced
        # at the FIRST git token and the chdir sits after it -- so on a line that also carries a decoy
        # `-C` the candidate set collapses to the decoy alone, git rejects it, and the rule allows:
        #
        #     git commit -C HEAD && git config <key> /nope              DENY   (the closure)
        #     git commit -C HEAD && cd . && git config <key> /nope      ALLOW  (the same write)
        #
        # Measured on this file before this change from the primary, a nested worktree and a linked
        # worktree, and with every chdir verb the guard above enumerates -- `cd`, `cd ./`, `pushd`,
        # `chdir`, `sl`, `Set-Location`, `Push-Location` -- plus the `;` spelling and the alias key:
        # THIRTEEN rows, every one ALLOW, every one landing in the shared config. `cd .` is a no-op, so
        # the poison token needs no intent and changes nothing about what the command does.
        #
        # THE FIX IS TO ANSWER THE QUESTION RATHER THAN TO DECLINE IT. When the disarming invocation
        # names no repository of its own, the directory the shell is standing in IS the target, and that
        # directory is the chdir this guard just found. Follow it with the SAME helper the resolver uses
        # and append it as a candidate.
        #
        # GATED ON THE INVOCATION NAMING NO REPOSITORY ITSELF, and that gate is what keeps this from
        # manufacturing a deny. If the disarming invocation carries its own `-C` or `--git-dir`, THAT
        # token decides where the write lands and the surrounding chdir does not -- appending it there
        # would let a governed chdir refuse a write aimed by an explicit token at an ungoverned repo,
        # which is the #1085 shape this rule has already been fixed for twice. "DOES NOT DECIDE" IS NOT
        # "DOES NOT MATTER": a RELATIVE `-C` is rooted in that chdir, which is the #1446 paragraph below.
        #
        # APPENDED LAST, NEVER FIRST. $where[0] is unchanged, so the unresolvable-target refusal below is
        # still decided on exactly the token it is decided on today, and a candidate that ANSWERS still
        # decides before this one is ever tried. The only reachable change is where the chain used to run
        # out and allow.
        #
        # COMPOSE, NEVER REPLACE -- the rule the resolver states for the same reason. A relative chdir in
        # the window resolves against a chdir in the PREFIX, so the two are joined. If the prefix carries
        # a chdir the helper cannot follow, nothing is appended at all: a base that is wrong is worse than
        # no base, because it produces a confident answer about the wrong repository.
        #
        # THE WINDOW IS READ OFF SCAN AND THE PREFIX OFF RAW, and the split is deliberate rather than an
        # oversight. A chdir inside a quoted VALUE is not a chdir, which is why the window uses the same
        # blanked string the guard above tests; $pfx is the resolver's own argument and stays RAW so this
        # rule and the resolver compose the identical prefix. See Get-ChdirTargetRaw for exactly what
        # quoting costs on the scan side -- one bare word survives, a spacey quoted target does not.
        #
        # AND WHEN THE INVOCATION DOES CARRY ITS OWN `-C`, THE SAME FOLLOWED CHDIR IS ITS BASE (BACKLOG
        # #1446), and it is consulted for a DENY ONLY. From an ungoverned clone `cd <primary> && git -C .
        # config <key> v` ALLOWED while writing the governed config, because the resolver rooted `-C .`
        # at the session cwd. $denyFold is the invocation's own `-C` tokens folded over the followed
        # chdir. It is asked after the chain below, only when that chain found nothing governed, and it
        # decides only when git answers GOVERNED on it. Test-WindowChdirUsable's header says why an ALLOW
        # is never decided on it, and what the extra git call still costs. A carried GIT_DIR or an own
        # --git-dir outranks any `-C`, so either one skips the fold. Rules 3 and 3d never see it.
        $chdirTarget = ""
        $denyFold = ""
        if ($chdirBefore -and -not $ownGitDir) {
            $winCd = Get-ChdirTargetRaw $chdirWin
            $pfxCd = Get-ChdirTargetRaw $pfx
            $pfxFollowable = $pfxCd -or ($pfx -notmatch "(?:^|\s)(?:$chdirVerbs)(?:\s|$)")
            if ($winCd -and $pfxFollowable) {
                $followed = $(
                    if ($pfxCd -and -not [System.IO.Path]::IsPathRooted($winCd)) { Join-Path $pfxCd $winCd }
                    else { $winCd })
                if (-not $ownDashC) { $chdirTarget = $followed }
                elseif (-not $carriedGitDir -and
                        (Test-WindowChdirUsable $followed $chdirWin $chdirToOwn $ownLead $ownWin $chdirVerbs)) {
                    $denyFold = Get-WindowFoldRaw $followed $ownWin
                }
            }
        }
        # ===============================================================================================
        # -AllTargets IS GATED ON $ownDashC, and the gate is the whole point (BACKLOG #1065).
        #
        # Sweeping EVERY `-C` on the line was too wide, and adversarial measurement caught it: from an
        # ungoverned clone, `git commit -C HEAD --amend && git -C <governed> status && git config
        # alias.lg "..."` was REFUSED, naming the governed repository -- while the alias write lands in
        # the clone the session is standing in. The refusal misdescribes what it blocked, which is the
        # #1085 defect this rule has already been fixed for once.
        #
        # If the DISARMING invocation carries no `-C` of its own, then no `-C` anywhere on the line names
        # ITS target, and the base is the only honest answer. That is the old single-token reading plus
        # the fallback, which is why this cannot reopen anything: measured over 335 corpus rows against
        # the pre-fix gate, gating this switch keeps all 31 closures and zero rows move DENY to ALLOW.
        #
        # WHEN the disarming invocation DOES carry a `-C`, the sweep stays on, because a bogus first
        # token must not end the question. The residual is stated rather than hidden: two `-C` tokens
        # inside one owning span are decided by whichever ANSWERS first, so a governed one can still win
        # over an ungoverned one. That errs CLOSED and is narrower than before this change.
        $where = @(Get-GitTargetCandidatesRaw $seg.Raw $pfx $cwdRaw -AllTargets:$ownDashC -BaseFallback:$fallbackOk -ExplicitFirst:$ownGitDir -CarriedGitDir $carriedGitDir)
        if ($where.Count -eq 0) { continue }

        # ROOT THE TARGET AGAINST THE SESSION CWD BEFORE ASKING GIT ANYTHING (BACKLOG #1061). This block
        # used to read `& git -C $where[0]` and `Get-ComparablePath $common $where[0]`, and with a
        # RELATIVE target it failed OPEN. Measured on the installed hook by two sessions independently:
        #     git -C <primary-absolute> config core.hooksPath /dev/null   -> DENIED
        #     git -C ../../..           config core.hooksPath /dev/null   -> ALLOWED
        #     cd ../../.. && git        config core.hooksPath /dev/null   -> ALLOWED
        # `../../..` is simply how a session in <primary>/.claude/worktrees/<x> names the repo root. It
        # needs no variable and no intent, and it disarms the ledger, claim and secret-leak commit gates
        # for every worktree at once -- verbatim what the deny text below says this rule exists to stop.
        #
        # THE MECHANISM IS A BASE THAT IS NOT A BASE. `rev-parse --git-common-dir` answers RELATIVE TO
        # THE TARGET: from the PRIMARY it returns the bare string ".git"; from a linked worktree it
        # returns an absolute path. Get-ComparablePath then resolved ".git" against $where[0] -- the
        # target token AS WRITTEN -- and GetFullPath demands a fully qualified base, so it threw, the
        # catch returned "", no root matched "", and `if (-not $govCfg) { continue }` allowed. The hole
        # was scoped to the primary precisely BECAUSE only the primary answers relatively, which is also
        # why the crux test (disarming FROM a linked worktree) stayed green straight over it.
        #
        # DO NOT "FIX" THIS WITH ONE TOKEN. `Get-ComparablePath $common $cwdRaw` still ALLOWS: ".git" is
        # relative to the TARGET, not to the session, so it resolves to <session-worktree>/.git -- a real
        # path that is not the primary's common dir. The gate would read as fixed and stay open for a
        # second, harder-to-see reason. Two steps are required: root the TARGET against the session cwd,
        # then root the common dir against THAT.
        #
        # AND THE ROOTED PATH GOES TO `git -C` TOO, not only into the comparison. `& git -C <relative>`
        # resolved against THIS HOOK PROCESS's cwd, which is not the session's -- so a relative target
        # naming a LINKED worktree made git exit 128 and fall through to ALLOW as well. Measured with the
        # two cwds deliberately diverged, `git -C .` and a relative sibling-worktree path both flipped
        # DENY -> ALLOW; the pytest harness does not set the subprocess cwd, so that divergence is the
        # condition under test, not a hypothetical. Get-FullPathRaw and NOT Get-ComparablePath, because a
        # Get-ComparablePath value is LOWERCASED and this file warns twice (the rule-3b resolver, and
        # inside rule 3d) that a lowercased path handed to `git -C` passes on Windows and silently misses
        # the real directory on a case-sensitive filesystem.
        #
        # THE TWO FAILURE CONDITIONS ARE DIFFERENT AND ARE ANSWERED DIFFERENTLY:
        #   * THE TARGET CANNOT BE RESOLVED AT ALL -- DENY. Nothing has been asked of git yet, so there is
        #     no evidence either way about which repository this writes to; "unresolvable means not
        #     governed" is exactly how this defect shipped, and reinstating it here would leave the fix
        #     one malformed cwd away from the hole it closes. It takes a payload whose cwd is itself
        #     non-absolute, so it costs an ordinary session nothing.
        #   * GIT FAILS ON A RESOLVED TARGET -- ALLOW, unchanged. That is git ANSWERING: the path is not a
        #     repository. test_a_non_repo_cwd_fails_open pins it, and the reason it pins it is that a
        #     guardrail which wedges on an unexpected shape gets uninstalled.
        # Under BOTH path forms (BACKLOG #5454): unresolvable under either is refused.
        $whereRaw = Get-FullPathRaw $where[0] $cwdRaw
        if (-not $whereRaw -or -not (Get-FullPathRaw $where[0] $cwdRaw -Lexical)) {
            Write-Deny -Rule "3c" -Detail "git config $badKey (unresolvable target)" -Reason @"
BLOCKED: this $(if ($viaWrite) { 'changes' } else { 'sets' }) '$badKey', and the gate cannot tell WHICH repository it would change it in.

The target path '$(Get-SafeForMessage $where[0])' could not be resolved to an absolute path from this
session's working directory ('$(Get-SafeForMessage $cwdRaw)'), so the check that would normally answer
"is this the shared configuration of a governed checkout?" cannot run at all.

'$badKey' is on the disarm list: $(if ($viaWrite) { 'changing' } else { 'setting' }) it in a governed repository turns off the ledger, claim and
secret-leak commit gates for every worktree of it at once. An unanswerable question about that key is
refused rather than assumed safe.

What to do instead:
  * Re-run it with an ABSOLUTE path for the target (`git -C "<full path>" config ...`). Then the gate can
    see which repository is being configured, and an ordinary non-governed repo is allowed as usual.
  * Ordinary per-user config (user.email, user.name, and anything not on the disarm list) is untouched by
    this rule in any spelling.
"@
        }

        # ===============================================================================================
        # THE TARGET IS AN ORDERED CHAIN, NOT $where[0] ALONE (BACKLOG #1065, second half).
        #
        # Try the candidates in order; the FIRST one git ANSWERS on decides, governed or not. Only one
        # thing changes meaning: "git failed on THIS token" now moves to the next candidate instead of
        # ending the rule. Every ALLOW whose named target is a real repository is reached identically,
        # because that target still answers first and still decides.
        #
        # THE CHAIN CANNOT TURN A CURRENT DENY INTO AN ALLOW. If $where[0] resolves and git answers on it,
        # the verdict is computed from exactly the values it was computed from before. The chain is only
        # ever consulted where the old code had already given up and allowed.
        #
        # AND THE UNRESOLVABLE-TARGET REFUSAL STAYS FIRST AND STAYS DECIDED ON $where[0], immediately above,
        # before any candidate is tried. A draft of this fix DEFERRED that refusal behind "did any candidate
        # answer", and adversarial measurement showed the cost: from a nested worktree with a non-absolute
        # payload cwd, `git -C ../../.. config <key> /v ; git -C <any real repo> log` went DENY -> ALLOW,
        # because the unrelated second command answered first and ended the rule while the governed,
        # unresolvable target was never refused at all. `../../..` from <primary>/.claude/worktrees/<x> is
        # the primary's own root -- the exact spelling #1061 was filed about. "Unresolvable means not
        # governed" is how this whole defect shipped; it is not reinstated here in any form.
        # ===============================================================================================
        # The followed chdir joins the chain HERE and nowhere earlier, so both properties above hold of
        # it unchanged: $where[0] never moves, and the refusal above has already been decided.
        if ($chdirTarget) { $where = @($where) + @($chdirTarget) }

        # THE DENY-ONLY FOLD (BACKLOG #1446) is asked LAST. $where is walked exactly as before; once one of
        # its candidates has answered, the rest of $where is skipped as before, and only the fold is left.
        # The fold decides only if git answers GOVERNED on it. It is not in $where, so $where[0] and the
        # refusal above are untouched. Asked last rather than first so that a slow git call on it cannot
        # delay a DENY $where already reached; see Test-WindowChdirUsable's header.
        $chain = @($where)
        if ($denyFold) { $chain += @($denyFold) }
        # UNDER BOTH PATH FORMS (BACKLOG #5454), the lexical one first: the chain and the added reading
        # are asked once in the pre-#5454 form and once in the folded form, and a governed answer under
        # either is the verdict. Each pass keeps the first-answer rule inside itself, so neither pass can
        # search the other's candidates for a deny; the second pass only runs where the first found none.
        $govCfg = $null
        foreach ($configLexical in @($true, $false)) {
            Set-PathForm $configLexical
            $answered = $false
            $candIndex = -1
            foreach ($cand in $chain) {
                $candIndex++
                if ($answered -and $candIndex -lt $where.Count) { continue }
                $candRaw = Get-FullPathRaw $cand $cwdRaw
                if (-not $candRaw) { continue }
                # git's answer, cached so the added reading below does not ask again (Get-CommonDirAnswer).
                $commonCmp = Get-CommonDirAnswer $candRaw
                if ($null -eq $commonCmp) { continue }
                # Repository identity, not a path prefix: Get-GovernedRootForCommon says why. $govCfg is null
                # whenever this line is reached, because the loop breaks as soon as it is set, so assigning
                # the function's answer is the inline walk it replaced.
                $govCfg = Get-GovernedRootForCommon $commonCmp
                # THE FIRST CANDIDATE GIT ANSWERS ON DECIDES, GOVERNED OR NOT -- so this break is
                # UNCONDITIONAL, and that is the load-bearing half. Reaching this line means `rev-parse`
                # succeeded on $cand, so $cand IS a repository and the roots walk above has just given the
                # final verdict for it. Breaking only on a hit would turn the chain into a SEARCH for a
                # governed target: a later candidate -- a `-C` belonging to a different command in the same
                # chain, or the cwd fallback -- could then manufacture a DENY the real target never earned,
                # and the refusal would name a repository the write was never going to touch. That is the
                # #1085 defect (a refusal that misdescribes what it blocked) reintroduced through a new door.
                #
                # The candidates that DID NOT answer are skipped by the `continue`s above and never reach
                # here, which is the whole point: "git failed on this token" now moves to the next candidate
                # instead of ending the rule, and that is the only behaviour this change adds.
                if ($govCfg -or -not $denyFold -or $candIndex -ge $where.Count) { break }
                $answered = $true
            }
            # THE ADDED READING (BACKLOG #5642, #5655), only where the chain above found nothing governed:
            # the disarming invocation's own window, read off the scan, so a single-quoted `-C`, --git-dir
            # or GIT_DIR names its path. The first candidate git answers on decides, as above, and only a
            # governed answer is used, so this can add a deny and never remove one. See THE ADDED READINGS.
            #
            # Its first window starts after the last separator before the last git word ahead of the disarm
            # (a `GIT` the token pattern misses must not reach back over `;`). That word comes
            # from Get-AnyGitWordBefore, which can match a `.git` path segment, the git in `--git-dir`, or a
            # git inside a closed `$( )` that owns nothing, so this window is not always the owning
            # invocation's. That makes false denies, and THE ADDED READINGS lists at least some of them,
            # not all. For a `-c <key>=<v>` disarm it runs on over the global options that follow, so
            # `git -c <key>=<v> -C <ungoverned> commit` reads that `-C` (review round b62475f26d). A
            # `config` disarm has every global option before it.
            if (-not $govCfg) {
                $readTo = $dis.Index
                if (-not $viaConfig) {
                    $keyAt = $dis.Groups['key'].Index
                    $globals = [regex]::Match($seg.Scan.Substring($keyAt),
                        '^\S*(?:\s+(?:-[Cc]\s+\S+|--(?:git-dir|work-tree|namespace)(?:=\S+|\s+\S+)|--?[A-Za-z][\w-]*(?:=\S+)?))*')
                    $readTo = $keyAt + $globals.Length
                }
                # THE OWNING GIT WORD IS READ AS WELL (BACKLOG #5655 step 1). The broad word answers the git
                # inside a `$( )` that closes before the disarm, so `git -C '<p>' -c user.name=$(git log -1)
                # config <key>` read no `-C`; the owning word skips a closed group. Its reading can only add
                # a deny. It is searched for only after the last true separator before the disarm, so
                # `git -C '<p>' log ; /usr/bin/git config <key>` cannot read the earlier command's `-C`
                # (the owning-word search skips a path-qualified git). It is used only where the span from it
                # to the disarm holds no more openers than closers (review round e9fa08d529), so `git -C
                # '<p>' log $(/usr/bin/git config <key>)` does not read the outer `-C` either. That compares
                # COUNTS, not nesting, so a span such as `x) $(...` passes.
                $gitWords = @(Get-AnyGitWordBefore $seg.Scan $dis.Index)
                $seps = [regex]::Matches($seg.Scan.Substring(0, $dis.Index), '(?:;|\|\|?|&&|(?<![<>&])&(?![>&]))')
                $base = $(if ($seps.Count -gt 0) { $seps[$seps.Count - 1].Index + $seps[$seps.Count - 1].Length } else { 0 })
                $ownAt = Get-GitWordBefore $seg.Scan.Substring($base) ($dis.Index - $base)
                if ($ownAt -ge 0 -and $base + $ownAt -ne $gitWords[0]) {
                    $span = $seg.Scan.Substring($base + $ownAt, $dis.Index - $base - $ownAt)
                    if (([regex]::Matches($span, '[({]')).Count -le ([regex]::Matches($span, '[)}]')).Count) { $gitWords += $base + $ownAt }
                }
                # A `--git-dir` AFTER A `-c <key>=<v>` DISARM IS PROMOTED TOO (BACKLOG #5655 step 3). The
                # window above reaches it, but $ownGitDir reads only up to the disarm, so the session cwd
                # answered first and `git -c core.hooksPath=/nope --git-dir=<p>/.git commit` was allowed
                # from outside. The promoted order is asked AFTER the unpromoted one, never instead of it,
                # and only a governed answer is used, so the promotion can add a deny and never remove one.
                $orders = @($ownGitDir)
                if (-not $ownGitDir -and $readTo -gt $dis.Index -and
                    $seg.Scan.Substring($dis.Index, $readTo - $dis.Index) -match '(?:^|\s)--git-dir[=\s]') { $orders += $true }
                $readings = foreach ($gw in $gitWords) { Get-InvocationReading $seg.Scan $readTo -GitAt $gw -Prior $seg.Prior }
                foreach ($explicitFirst in $orders) {
                    foreach ($reading in @($readings)) {
                        $govCfg = Find-FirstAnsweringRoot (Get-InvocationCandidates $reading $cwdRaw `
                                      -ExplicitFirst:$explicitFirst -CarriedGitDir $carriedGitDir) $cwdRaw
                        if ($govCfg) { break }
                    }
                    if ($govCfg) { break }
                }
            }
            if ($govCfg) { break }
        }
        Set-PathForm $false
        if (-not $govCfg) { continue }

        # BACKLOG #1082: SAY WHAT IS TRUE OF THE SCOPE ACTUALLY BEING WRITTEN. A --global or --system
        # write does NOT land in this repository's config -- it lands in the per-user or machine-wide
        # file -- so the sentence below was false for those scopes. THE VERDICT DOES NOT MOVE: git
        # falls back to those scopes when the repository does not set the key, so the write can still
        # disarm this checkout by inheritance, and whether it does is NOT knowable from the command.
        #
        # Measured 2026-08-27 and it depends on WHERE YOU READ FROM, which the row does not say:
        #   from a worktree   core.hooksPath IS set at worktree scope (75 of 76 config.worktree files)
        #                     -> a --global write of that key loses to the more specific scope
        #   from the primary  UNSET at every scope (exit 1; control core.bare exit 0)
        #                     -> a --global write of that key WOULD take effect
        # Denying is the correct conservative default for both.
        #
        # NOTHING HERE MAY REASSURE. A round-4 candidate printed "This does NOT change the shared
        # configuration" and three verifiers graded it BLOCKING: segments are judged one at a time and
        # Write-Deny exits on the first hit, so on a multi-line command whose LATER segment does a
        # local write, that sentence would print over a real disarm.
        $scopeFlag = if ($seg.Scan -cmatch '(?:^|\s)--(?<sc>global|system)(?:\s|$)') { $Matches['sc'] } else { $null }
        $opening = if ($scopeFlag) {
            "BLOCKED: '$badKey' is on the disarm list, and --$scopeFlag writes your " +
            $(if ($scopeFlag -eq 'global') { 'per-user' } else { 'machine-wide' }) +
            " git configuration rather than this repository's.`n`nGit falls back to that scope when " +
            "$($govCfg.Display) does not set the key itself, so the write can still disarm this " +
            "checkout's hooks. Which case applies is not knowable from the command alone, so it is refused."
        }
        else {
            # A write mode may REMOVE the key (BACKLOG #5588), so "setting" would misdescribe it.
            "BLOCKED: $(if ($viaWrite) { 'changing' } else { 'setting' }) '$badKey' would change the SHARED git configuration of $($govCfg.Display)."
        }
        # The mechanism paragraph is scope-aware for the same reason the opening is: the shared-.git
        # sentence is TRUE of a repository-scope write and FALSE of --global/--system.
        $mechanism = if ($scopeFlag) {
            "This is refused on the REACH, not on where the file lands: a key inherited from the " +
            "$(if ($scopeFlag -eq 'global') { 'per-user' } else { 'machine-wide' }) scope applies to " +
            "every repository on this machine that does not override it, including every worktree of " +
            "$($govCfg.Display)."
        }
        else {
            "Every worktree of this repository shares one .git directory, so this is not a local " +
            "change: it takes effect for all of them at once."
        }
        Write-Deny -Rule "3c" -Detail "git config $badKey" -Reason @"
$opening

$mechanism

Repointing core.hooksPath (or aliasing a command, or redirecting core.worktree) disables the
commit-time ledger, claim and secret-leak gates, and nothing would report that they had stopped
running.

What to do instead:
  * If a commit hook is failing, FIX THE CAUSE -- the hook output names it. Never route around a gate;
    that converts a caught problem into an uncaught one.
  * If you need a different hook set for a genuine reason, that is a repository decision. STOP and tell
    the user: "I need to change core.hooksPath on the shared repo and the worktree gate blocked it."
  * Ordinary per-user config (user.email, user.name, and anything that is not on the disarm list) is
    untouched and needs no workaround.
"@
    }

    # -----------------------------------------------------------------------------------------------
    # Rule 3d -- `git worktree remove` / `move`, which DESTROYS OR RELOCATES ANOTHER SESSION'S CHECKOUT.
    # Every rule above protects a tree from being swapped; this one protects it from being deleted, which
    # is strictly worse and was entirely unguarded. The verb list could never have caught it: `worktree`
    # is two tokens (`worktree remove`) where every other entry is one.
    #
    # THIS RULE ONCE JUSTIFIED HAVING NO CWD CHECK WITH "git refuses to remove the worktree you are
    # STANDING in, so a remove that reaches git is aimed at somebody else's". THAT INFERENCE IS
    # UNREACHABLE FROM HERE (BACKLOG #1041). A PreToolUse hook decides whether anything reaches git at
    # all, so git's refusal never happens and the premise is never tested -- a rule cannot defer to a
    # guard that runs only after it has already decided. Reproduced: a session standing in a linked
    # worktree ran `git worktree remove <that same path>` and was told the tree belonged to ANOTHER
    # SESSION, then sent to confirm with a colleague who does not exist.
    #
    # So the cwd check is now made rather than argued for, just below. It is narrow on purpose: it
    # establishes "this IS the tree you are standing in", which is the one ownership fact available
    # here. It does NOT establish the converse -- a worktree that is not yours to stand in may still be
    # nobody's, and this rule has no occupancy or authorship signal to tell those apart. The deny text
    # below says only what is checked.
    #
    # The target is the PATH ARGUMENT, not the cwd, and it cannot be judged with Test-Governed: a linked
    # worktree is exempt there (correctly, for tree swaps) and a sibling worktree falls outside the roots
    # entirely. Ask git whether the path is a registered worktree of a governed repo instead. Any git
    # failure -- a path that is not a worktree, or does not exist -- falls through to ALLOW.
    # -----------------------------------------------------------------------------------------------
    # ONE TARGET PER CANDIDATE VICTIM, not one per segment: Get-WorktreeVictimTokens can name more
    # than one, and the body below judges each. Its every `continue` therefore moves on to the next
    # candidate, which is what makes a candidate that resolves to nothing unable to hide another.
    # WHERE A VICTIM ENDS (review round cfbde907): at a command separator, and also at a `}` or `)` that
    # closes a script block or substitution, and at a lone `&`. Without the last three `& {git worktree
    # remove <wt>}`, `$(git worktree remove <wt>)` and `git worktree remove <wt>&` read `<wt>}`, `<wt>)`
    # and `<wt>&`, which name nothing, and were allowed. Not quote-aware, like the split it widens.
    # A `}` or `)` that closes the shell's own `${...}` or `$(...)` inside the victim is not a closer.
    $wtVictimSplit = '(?:&&|\|\||;|\||(?<!\$\{[^}]*)\}|(?<!\$\([^)]*)\)|(?<![<>&])&(?![>&]))'
    $wtTargets = foreach ($seg in (Get-ScannableSegments $cmd (Get-HostConvention $tool))) {
        # CASE-INSENSITIVE ON WINDOWS (review of BACKLOG #5643): there `Git` and `GIT` run git.exe, and
        # a case-sensitive test let `Git worktree remove <governed>` through. Elsewhere it stays exact.
        # Only a `Git` that STARTS A COMMAND counts that way (review round e48b0ecc): `echo Git worktree
        # remove <wt>` prints, and the first reading would otherwise refuse it for what it names.
        $wtGitHere = ($seg.Scan -cmatch $gitInvocation) -or ($IsWindows -and
            $seg.Scan -match '(?:^|[;&|(){}`])\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:\S*[\\/])?git(?:\.exe)?["'']?(?:\s|$)')
        if (-not $wtGitHere) { continue }
        if ($seg.Scan -cnotmatch '\bworktree\s+(?<wtverb>remove|move)(?=\s|$)') { continue }
        $wtVerb = $Matches['wtverb']

        # The worktree acted on is a positional token after the subcommand, and
        # Get-WorktreeVictimTokens returns EVERY reading of which one: the token after `--`, and the
        # first non-flag token under each comparison. Each is judged below. The tokens are read
        # QUOTE-AWARE (BACKLOG #1064, defect A). This was `$after -split '\s+'` followed by
        # `.Trim('"', "'")` -- a tokeniser that never reads the quotes it strips. A quoted path
        # containing a SPACE became two tokens, the first was taken, `git -C` failed on the truncated
        # path, and the `continue` below fell through to ALLOW. Measured on a rig whose primary is
        # `<tmp>\Pri mary`: all four spellings (double-quoted, single-quoted, unquoted, and the `-C`
        # form) ALLOWed, while the identical rig with the one space removed DENIED all four. Quoting
        # the path did not help, which is the tell that the quotes were never being parsed.
        #
        # It is latent on THIS machine only because the primary checkout happens to have no space in
        # its path. A path with a space is ordinary on Windows, and "latent because of an accident of
        # this machine's paths" is an unexercised precondition rather than a mitigation.
        #
        # The alternation relies on .NET permitting DUPLICATE named groups, so `$m.Groups['q']` is
        # whichever branch matched. That is unusual enough to be worth naming: most engines reject the
        # pattern outright. Validated against the flag, both quote styles, an embedded space, an
        # unterminated quote and empty input before it was written here.
        $after = ($seg.Raw -replace ('(?s)^.*?\bworktree\s+' + $wtVerb + '\b'), '')
        # ORIGIN/MAIN'S SPLIT, ON PURPOSE (review round e48b0ecc). The closer split below is not
        # quote-aware, and here it cut `"<tmp>/a (1)/wt3"` short and lost the deny this reading made.
        $after = ($after -split '(?:&&|\|\||;|\|)', 2)[0]
        $oldPfx = ($seg.Raw -split ('(?s)\bworktree\s+' + $wtVerb + '\b'), 2)[0]
        $oldVictims = @(Get-WorktreeVictimTokens $after)

        # EVERY INVOCATION ON THE LINE, NOT THE FIRST RAW MATCH (BACKLOG #5643). The reading above slices
        # the RAW line at its FIRST `worktree remove|move`, so a quoted mention before the real command
        # (`echo 'git worktree remove x' ; git worktree remove <governed>`), or a second invocation after
        # one that names nothing governed, was never judged -- measured ALLOW for both, and the base came
        # from whichever `-C` the line held first, so a later command's `-C` re-rooted a relative victim.
        #
        # THE READING ABOVE IS KEPT, UNCHANGED AND FIRST, and these are ADDED after it, so no deny it made
        # can be lost. Each extra one is found on SCAN, where a quoted mention is blanked, and its end is
        # mapped back to RAW through Get-ScanRawIndexMap, because Scan and Raw are not the same length
        # and the victim must be read quote-aware off Raw (#1064). It also carries its own invocation's
        # window, so its base is resolved from ITS `-C` and the chdirs before IT. Where the map cannot be
        # built, only the reading above runs, which is the pre-change behaviour.
        $oldRawMatch = [regex]::Match($seg.Raw, '(?s)^.*?\bworktree\s+' + $wtVerb + '\b',
                                      [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $oldEnd = $(if ($oldRawMatch.Success) { $oldRawMatch.Index + $oldRawMatch.Length } else { -1 })
        $oldWindow = $null
        $added = @()
        $map = Get-ScanRawIndexMap $seg
        if ($null -ne $map) {
            foreach ($sm in [regex]::Matches($seg.Scan, '\bworktree\s+(?<wtverb>remove|move)(?=\s|$)')) {
                $inv = Get-OwnInvocationWindow $seg.Scan $sm.Index -SeparatorInToken -IgnoreCase:$IsWindows
                # A `worktree remove` with no git token in front of it is not a git subcommand:
                # `echo worktree remove x` stops here.
                if (-not $inv.Own) { continue }
                # NOR IS ONE WITH A COMMAND SEPARATOR between that token and it: `git status ; echo
                # worktree remove x` belongs to `echo`. Only a TRUE separator counts -- `;`, `|`, `||`,
                # `&&` and a lone `&` -- because the wider class `[;&|(){}]` also matches characters
                # INSIDE one invocation, at least `${HOME}`, `$(pwd)`, `2>&1` and `&>` (review round
                # 8d822d77). Skipping on that class let `echo 'git worktree remove x' ; git -C ${HOME}
                # worktree remove <governed>` through, and the next fix, judging it with the first base
                # only, still let a relative victim through.
                $ownEnd = $inv.Own.Index + $inv.Own.Length
                if ($ownEnd -gt $sm.Index) { continue }
                if (Test-TrueSeparatorIn $seg.Scan.Substring($ownEnd, $sm.Index - $ownEnd)) { continue }
                # AND THE git WORD MUST START ITS COMMAND (review round cfbde907): `git worktree remove
                # <o>/nope ; echo git worktree remove <wt>` read the printed `git` as an invocation and
                # refused the line for what it named. Between the window start and the git WORD only
                # whitespace, environment assignments and a directory part of the program path may stand.
                # The git word is found inside the match, which can begin on the character before it.
                $gitWordAt = $inv.Own.Index + [Math]::Max(0, $inv.Own.Value.IndexOf('git', [System.StringComparison]::OrdinalIgnoreCase))
                $ownLead = $(if ($gitWordAt -gt $inv.Start) { $seg.Scan.Substring($inv.Start, $gitWordAt - $inv.Start) } else { "" })
                if ($ownLead -notmatch '^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:\S*[\\/])?$') { continue }
                # THE OWN WINDOW IS ALWAYS OFFERED. A base can only add a deny, so offering it costs at
                # most a false deny; where its `-C` cannot be read the resolver answers nothing and only
                # the first base is tried.
                $win = [pscustomobject]@{
                    ScanPrefix = $seg.Scan.Substring(0, $inv.Own.Index)
                    DashCText  = $inv.CmdWin
                }
                $rawEnd = $map[$sm.Index + $sm.Length]
                # THE SAME MATCH AS THE FIRST READING: hand it the window, and add only a victim that the
                # closer split reads differently (`<wt>}` there, `<wt>` here), so a glued closer on the
                # only invocation is still judged without repeating the first reading's own victims.
                $sameAsOld = ($rawEnd -eq $oldEnd)
                if ($sameAsOld) { $oldWindow = $win }
                $a2 = ($seg.Raw.Substring($rawEnd) -split $wtVictimSplit, 2)[0]
                $a2Victims = @(Get-WorktreeVictimTokens $a2)
                foreach ($v in $a2Victims) {
                    if ($sameAsOld -and @($oldVictims | Where-Object {
                                [string]::Equals($_, $v, [System.StringComparison]::Ordinal) }).Count -gt 0) { continue }
                    $added += [pscustomobject]@{
                        Seg = $seg; WtVerb = $sm.Groups['wtverb'].Value; VictimRaw = $v
                        PrefixForVars = $seg.Raw.Substring(0, $map[$sm.Index]); Window = $win
                    }
                }
                # THE SHELL'S OWN WORDS (BACKLOG #5643 added item 2). Both splits above cut at a
                # separator inside quotes, and the victim tokenizer splits a word quoted in part, keeps a
                # posix escape's backslash and reads `$'...'` as a bare `$`, so `"<tmp>/x;y/../<wt>"`,
                # `"<tmp>/Primary-"wt`, `$'<wt>'` and `<tmp>/x\;y/../<wt>` named nothing and were ALLOWED
                # on origin/main 2c5ee633840. Get-ShellWordVictims reads the words after this verb as the
                # shell does; a victim no reading above named is judged too, so this adds and never removes.
                if ($seg.Conv -in @('posix', 'pwsh')) {
                    $read = @($a2Victims + $(if ($sameAsOld) { @($oldVictims) } else { @() }))
                    foreach ($v in @(Get-ShellWordVictims $seg.Raw.Substring($rawEnd) $seg.Conv)) {
                        if (@($read | Where-Object { [string]::Equals($_, $v, [System.StringComparison]::Ordinal) }).Count -gt 0) { continue }
                        $added += [pscustomobject]@{
                            Seg = $seg; WtVerb = $sm.Groups['wtverb'].Value; VictimRaw = $v
                            PrefixForVars = $seg.Raw.Substring(0, $map[$sm.Index]); Window = $win
                        }
                    }
                }
            }
        }
        foreach ($victimRaw in $oldVictims) {
            [pscustomobject]@{
                Seg = $seg; WtVerb = $wtVerb; VictimRaw = $victimRaw
                PrefixForVars = $oldPfx; Window = $oldWindow
            }
        }
        $added
    }
    foreach ($wtTarget in @($wtTargets)) {
        $seg = $wtTarget.Seg
        $wtVerb = $wtTarget.WtVerb
        $victimRaw = $wtTarget.VictimRaw

        # BACKLOG #1059 -- resolve a victim named through a shell variable, WHERE THAT IS DECIDABLE.
        # A segment is a LINE, so `p=<path>; git worktree remove "$p"` carries its own assignment.
        # ADDITIVE BY CONSTRUCTION: an unresolvable token returns $null and falls through to exactly
        # today's handling, so this can only DENY a case the gate could already have decided.
        $prefixForVars = $wtTarget.PrefixForVars
        $victimResolved = Resolve-ShellIndirection $victimRaw $prefixForVars
        if ($victimResolved) { $victimRaw = $victimResolved }

        # RESOLVE THE VICTIM AGAINST THE BEST AVAILABLE ESTIMATE OF THE DIRECTORY GIT WILL STAND IN
        # (defect B) -- an ESTIMATE, and the residual list below names where it is wrong -- by calling
        # the resolver rules 3 and 3c already use rather than growing a fourth. This read
        # `& git -C $victimRaw`, which resolves a relative token against THIS HOOK PROCESS's cwd; the
        # rejected #1064 attempt changed it to the SESSION cwd, which is also wrong. git resolves it
        # against the EFFECTIVE working directory, and both a `-C` flag and a prefix `cd` change that.
        #
        # THE TWO ANSWERS COINCIDE WHEN THE SESSION CWD SITS AT THE SAME DEPTH UNDER THE SAME PARENT
        # as the `-C` target -- which is the ordinary sibling-worktree shape here. So a rig built only
        # from sibling worktrees reports a gate that resolves against the wrong directory as working,
        # and the attempt that did exactly that was measured green. The test file keeps a same-depth
        # row LABELLED BLIND beside a deeper row and an other-parent row for that reason.
        #
        # Get-GitTargetCandidatesRaw reads a `-C` case-sensitively and otherwise follows exactly one
        # followable `cd`/`pushd` in the prefix, falling back to the cwd. Its first candidate is the
        # effective directory. Rooting it against $cwdRaw first is #1061's fix, unchanged.
        #
        # RESIDUALS -- READ THIS AS "AT LEAST THESE", NOT AS AN ENUMERATION. The first version of this
        # comment listed two and asserted the new base "equals the directory git will actually stand
        # in". That is FALSE for every shape below, and an adversarial re-read found them in an hour,
        # which is the reason for the hedge rather than a longer list (CLAUDE.md section 11, SDS-3.6).
        #
        #   * A VICTIM NAMED THROUGH A COMPUTED VARIABLE. `Resolve-ShellIndirection` (BACKLOG #1059)
        #     now follows a variable assigned from a LITERAL earlier in the same line, which is what
        #     the two spellings pinned as an open residual actually were. It does NOT follow `$(...)`,
        #     a variable of a variable, an environment value, or an assignment on an earlier line --
        #     those are runtime facts, it returns $null, and this rule keeps its prior behaviour.
        #     tests/test_worktree_gate_control_plane.py asserts BOTH halves; the ALLOW half is a
        #     negative control (BACKLOG #1000), not an endorsement, and it is what stops a later fix
        #     from denying every sigil and breaking `git worktree remove "$HOME/scratch"`.
        #   * A `-C` VALUE CONTAINING A SPACE. Get-GitTargetCandidatesRaw matches `-C\s+"?([^"\s]+)"?`,
        #     and `[^"\s]+` stops at the space: measured, `git -C "C:/Pri mary" ...` captures
        #     `C:/Pri`. This is the SAME space family the victim scan above now handles, so this rule
        #     is quote-aware on one operand and not the other. It belongs to the resolver.
        #   * CUMULATIVE `-C`, and A `-C` BELONGING TO ANOTHER COMMAND on the same line -- NARROWED
        #     2026-11-12 (BACKLOG #5643), NOT FIXED. The first base still reads the line's first `-C`;
        #     the invocation's own base, tried after it, folds that invocation's own `-C` tokens in
        #     order. But the own base answers NOTHING where the chdir before the invocation cannot be
        #     followed (two of them, a subshell, `cd -`, a quoted target with a space, a `popd`), and
        #     then another command's `-C` still decides: measured, `git -C <o2> status ; cd "<wt>/a
        #     b/.." && git worktree remove ../Primary-wt2` from an ungoverned cwd is ALLOWED. Both
        #     shapes can also still cost a false deny through the first base, as before.
        #   * A QUOTED MENTION BEFORE THE REAL COMMAND, and A SECOND INVOCATION ON ONE LINE -- NARROWED
        #     2026-11-12 (BACKLOG #5643), NOT proven fixed. The added reading judges a `worktree
        #     remove|move` found on SCAN with a git token before it and no command separator between,
        #     against the first base and its own invocation's base; where that invocation's `-C`
        #     cannot be read (a value the shell would expand, one the scan blanked) only the first base
        #     is tried. The added reading does NOT judge, at least: one inside a quoted span the scan
        #     blanks (an interpreter payload is recursed separately), one with no git token before it
        #     on its segment, one whose git token `$gitInvocation` does not recognise, and one behind a
        #     separator inside a substitution such as `$(cd x; pwd)`, one whose git word is not at
        #     command position (`command git`, `sudo git`, a printed `echo git`), and one whose owning
        #     git token is itself inside a substitution in its flags (`-c x=$(git rev-parse HEAD)`),
        #     which then loses the outer `-C`. The FIRST reading still judges
        #     whatever the line's first raw match is, a quoted mention included, so a mention can still
        #     be refused for what it names.
        #   * NOT FOLLOWED BY EITHER BASE, at least: a chdir on an EARLIER LINE of the command, a
        #     `Set-Location -Path <dir>` (read as the directory `-Path <dir>`), and a Set-Location inside
        #     a PowerShell `& { }` block, which does move the session but reads as a subshell here.
        #   * A VICTIM GLUED TO A CLOSER -- NARROWED 2026-11-13 (review round cfbde907), NOT FIXED. In the
        #     ADDED reading `<wt>}`, `<wt>)` and `<wt>&` end at the closer; the first reading keeps
        #     origin/main's split, because the closer split is not quote-aware, and the added reading
        #     adds the closer-split victim beside it. A victim glued to a closing posix BACKTICK (``
        #     x=`git worktree remove <wt>` ``), ALLOWED on 2026-11-18, is refused through
        #     Get-AddedCommandReadings, which spells the span `$( )`; this reading still does not split
        #     at a backtick.
        #   * A `cd` WHOSE TARGET LEAF IS LITERALLY `git`. The `$at` git-token regex below matches
        #     inside that PATH, so $pfx is truncated and the prefix is misread. A `~/git` or
        #     `C:\git` directory is ordinary on a developer's box, so this is the most reachable of
        #     the set.
        #   * A FAILED `cd`, and a SUBSHELL prefix `( cd x && git ... )`.
        #   * COMPOSE vs PREFER -- FIXED 2026-08-26 (BACKLOG #1085), and listed here rather than
        #     deleted so this inventory is not read as still complete. The resolver used to PREFER
        #     `-C` and discard a `cd` prefix; it now COMPOSES them, joining a RELATIVE `-C` onto the
        #     `cd` target and leaving an ABSOLUTE one alone. The fix is in the resolver, which is
        #     where this note said it belonged. The three bail-outs (`popd`, `cd -`, a subshell
        #     prefix) now guard both branches, so the FAILED-`cd` and SUBSHELL entries above are
        #     unchanged by it.
        #   * THE PRE-SPLITTERS ARE NOT QUOTE-AWARE. The first reading splits with
        #     `(?:&&|\|\||;|\|)`, so a quoted victim path containing `;` or `&&` is truncated before the
        #     quote-aware scan runs. The added reading splits with $wtVictimSplit, defined above the
        #     segment loop, which also cuts at a `}`, `)` or lone `&`, so there a quoted path holding
        #     one of those is truncated too, and only the first reading judges it. NARROWED 2026-11-29
        #     (BACKLOG #5643 added item 2), NOT FIXED: where the added reading judges an invocation, it
        #     also judges the victim Get-ShellWordVictims reads, so a separator inside quotes, a word
        #     quoted in part, `$'...'`, a posix `\;` and a PowerShell `''` are read as the shell reads
        #     them. An invocation only the first reading judges (`sudo git worktree remove ...`, a line
        #     with no scan map) keeps the quote-blind splits, and so does a victim after anything
        #     Read-ShellWords does not read, a substitution or an expansion before it included.
        #
        # All of these belong to the RESOLVER rather than to this rule; fixing them here would be the
        # fourth resolution rule in one file, which is what calling the shared helper exists to avoid.
        $at = [regex]::Match($seg.Raw, $gitInvocation)
        $pfx = $(if ($at.Success) { $seg.Raw.Substring(0, $at.Index) } else { "" })
        $where = @(Get-GitTargetCandidatesRaw $seg.Raw $pfx $cwdRaw)
        # UNDER BOTH PATH FORMS (BACKLOG #5454), the lexical one first: the bases, the rooted victim and
        # its common dir are worked out once in the pre-#5454 form and once in the folded form, and a
        # governed answer under either is the verdict. git is asked through Get-CommonDirAnswer, which
        # also hands over the ABSOLUTE common dir git resolves, and caches both per rooted path.
        $govWt = $null
        foreach ($victimLexical in @($true, $false)) {
            Set-PathForm $victimLexical
            $base = $(if ($where.Count -gt 0) { Get-FullPathRaw $where[0] $cwdRaw } else { "" })
            if (-not $base) { $base = $cwdRaw }

            # THE INVOCATION'S OWN BASE, TRIED SECOND (BACKLOG #5643). The base above comes from the FIRST
            # `-C` on the line and the chdir before the FIRST git token, whichever command they belong to.
            # This one is resolved from THIS invocation's window: its own `-C` tokens folded in order, over
            # the single chdir before it, read off SCAN so a quoted mention is not a chdir. It is ADDED and
            # tried after the first, so a victim either base names as governed is refused, and nothing
            # the first base refused can pass. A window the resolver cannot read adds nothing.
            $bases = @($base)
            if ($wtTarget.Window) {
                $ownWhere = @(Get-GitTargetCandidatesRaw $seg.Raw $wtTarget.Window.ScanPrefix $cwdRaw `
                                  -OwnWindow -DashCText $wtTarget.Window.DashCText)
                $ownBase = $(if ($ownWhere.Count -gt 0) { Get-FullPathRaw $ownWhere[0] $cwdRaw } else { "" })
                if ($ownBase -and -not [string]::Equals($ownBase, $base, [System.StringComparison]::Ordinal)) {
                    $bases += $ownBase
                }
            }
            $triedAbs = @()
            foreach ($tryBase in $bases) {
                $victimAbs = Get-FullPathRaw $victimRaw $tryBase
                if (-not $victimAbs) { $victimAbs = $victimRaw }
                # An absolute victim resolves the same against both bases; ask git about it once.
                if ($triedAbs -ccontains $victimAbs) { continue }
                $triedAbs += $victimAbs

                $victimCommonCmps = Get-CommonDirAnswer $victimAbs -Reask
                if ($null -eq $victimCommonCmps) { continue }
                foreach ($victimCmp in $victimCommonCmps) {
                    # CULTURE OR ORDINAL, as in Test-Governed: a match denies, so each half only adds
                    # denies. The ordinal half catches a combining mark after the slash, which the culture
                    # StartsWith misses. The continuation keeps its pre-#5643 indent: a test rebuilds this
                    # exact text as a control.
                    foreach ($r in $roots) {
                        if ($victimCmp -eq $r.Compare -or $victimCmp.StartsWith("$($r.Compare)/") -or
                $victimCmp.StartsWith("$($r.Compare)/", [System.StringComparison]::Ordinal)) { $govWt = $r; break }
                    }
                    if ($govWt) { break }
                }
                if ($govWt) { break }
            }
            if ($govWt) { break }
        }
        Set-PathForm $false
        if (-not $govWt) { continue }

        # Is the victim the tree THIS session is standing in? $victimCmp above is the shared COMMON git
        # dir -- every worktree of one repo reports the same value, so it cannot answer this. Resolve
        # both TOPLEVELS instead. A git failure leaves $isSelf false, which keeps the pre-existing text.
        #
        # $cwdRaw, NEVER $cwd. $cwd is the Get-ComparablePath form, which is LOWERCASED, and this file
        # already warns at the top of the rule-3b resolver that every `git -C` must take the raw path:
        # on a case-sensitive filesystem `git -C /tmp/.../primary-wt` misses the real `.../Primary-wt`.
        # Written with $cwd first, it passed on Windows (case-insensitive) and failed on the Linux CI
        # leg, where the lookup returned nothing, $isSelf went false, and BOTH branches emitted the
        # generic deny -- byte-identical, which is exactly what the non-vacuity test below asserts
        # against. Platform-masked, and caught only because that test compares the two denies.
        # $victimAbs, NOT $victimRaw (BACKLOG #1064). This asks git the same question the common-dir
        # lookup above asks, so it must be handed the same ROOTED path -- with the raw token it
        # resolved against the hook process's cwd and returned nothing for every relative spelling,
        # leaving $isSelf false and both branches emitting the generic deny. That is the identical
        # defect the note above this line already records for the $cwd/$cwdRaw case, one call down.
        $victimTopRaw = "$(Invoke-GitRead @('-C', $victimAbs, 'rev-parse', '--show-toplevel'))".Trim()
        if (-not $victimTopRaw) { $victimTopRaw = $victimAbs }
        $victimTop = Get-ComparablePath $victimTopRaw
        $selfTop = Get-ComparablePath "$(Invoke-GitRead @('-C', $cwdRaw, 'rev-parse', '--show-toplevel'))".Trim()
        $isSelf = $victimTop -and $selfTop -and [string]::Equals($victimTop, $selfTop, [System.StringComparison]::Ordinal)

        # FOLD THE OPERATOR'S SPELLING BEFORE IT ENTERS A REASON, which every other rule in this file
        # already does and this one did not. It matters MORE after the quote-aware tokeniser above:
        # the old `-split '\s+'` could not produce a token containing whitespace, so the interpolation
        # was accidentally safe; a quoted token can now carry spaces AND TABS, and a tab is one of the
        # three characters Get-SafeForMessage exists to neutralise. This change widened what reaches
        # the reason, so it owns the fold. (A newline still cannot arrive here -- segments are split
        # per line above -- so this closes the reachable half, not a whole class.)
        $victimMsg = Get-SafeForMessage $victimRaw
        $govMsg = Get-SafeForMessage $govWt.Display
        $listCmd = "git -C $(Get-SafeForCommand $govWt.Display) worktree list"
        # `move` HAS ITS OWN TWO TEXTS, AND THEY COME FIRST. Both verbs reach this rule, and the
        # removal texts further down talk about deletion, the surviving branch and remove.ps1, none of
        # which is true of a move. A move deletes nothing: what it breaks is every record keyed on the
        # old PATH. Being first also means a move never reads remove.ps1 to build text it will not print.
        #
        # THE BACKTICKS IN THESE TEXTS ARE DOUBLED, and the removal text's were not. In an expandable
        # here-string a single backtick is an escape, so the old ``remove.ps1 -DeleteBranch`` printed a
        # CARRIAGE RETURN in place of its first two characters and dropped the other backticks.
        # Write-Deny exits, so the second call in each pair runs only when the first did not.
        if ($wtVerb -eq 'move') {
            if ($isSelf) {
                Write-Deny -Rule "3d" -Detail "git worktree $wtVerb (own worktree)" -Reason @"
BLOCKED: 'git worktree $wtVerb $victimMsg' acts on THE WORKTREE THIS SESSION IS RUNNING IN.

This is not somebody else's tree and nothing here says it is. Moving your own checkout mid-session
changes the path under the files you are working on. This session's working directory would name a
directory that is no longer there, and so would every claim, allocation and seat record keyed on
that path.

There is no version of this you can run from here.

What to do instead:
  * If the work needs a different directory, make a new worktree there and leave this one where it is.
  * If this tree really must sit somewhere else, that is the user's decision, after this session
    ends. Tell them: "I want the worktree $victimMsg moved, and I need you to decide."
"@
            }
            Write-Deny -Rule "3d" -Detail "git worktree $wtVerb" -Reason @"
BLOCKED: 'git worktree $wtVerb $victimMsg' acts on a worktree of $govMsg that is NOT the tree
this session is running in. This gate cannot tell whether another session is using it -- it has no
occupancy or authorship signal -- so it refuses rather than guess.

If it IS in use, moving it takes the directory out from under that session. Its working directory
stops existing, and it finds out when its next file read fails. Every claim, allocation and seat
record keyed on the old path stops matching too, and an allocation cannot be re-keyed.

What to do instead:
  * There is no checked route for a move, and a session does not run one. If the tree must sit
    somewhere else, that is the user's decision. Tell them: "I want the worktree $victimMsg moved,
    and I need you to decide."
  * To see where each worktree sits and what it is on, look:
        $listCmd
"@
        }

        # WHICH ROUTE CAN REACH THE VICTIM? The remedy has to be one that can actually reach it
        # (BACKLOG #1057), and since vault BACKLOG #1017 there are three, each with its own reach.
        # Which mechanism makes which layout: the WHICH MECHANISM MADE THIS WORKTREE block above.
        #
        #   * `remove.ps1 -Path <abs path>` is the CHECKED route: any registered linked worktree that
        #     is NOT under .claude/worktrees. It refuses a tree a session is recorded in, an unreadable
        #     session registry, and a tree holding anything uncommitted; its own header has the list.
        #     It runs as a script, so the removal inside it never reaches this rule, which scans the
        #     tool call's command line. That is what makes it a route a session can run.
        #   * `remove.ps1 -Name <dir>` resolves only the <primary>-<dir> sibling. It has no occupancy
        #     check. It is printed only as the fallback below.
        #   * `prune-merged.ps1` is dry-run by default and consults occupancy, for siblings only. It
        #     excludes anything with a `.claude/worktrees/` path segment OUTRIGHT.
        #
        # A TREE UNDER .claude/worktrees GETS NO COMMAND AT ALL, ON PURPOSE (BACKLOG #1038, Manager
        # decision batch 184). The occupancy check behind -Path reads the directory a session was
        # launched in, and a subagent under `isolation: worktree` is recorded under its PARENT's, so
        # its tree reads as empty. The engine's -Path refuses that population for this reason; the
        # text does not print the command for it against any governed repository.
        #
        # THE HUMAN WAS THE ONLY ACTUATOR HERE UNTIL 2026-10-04, AND THAT POSTURE IS REVERSED FOR
        # REMOVAL ONLY. Both deny texts used to hand the removal to the user ("it is not yours to
        # run"). Owner instruction, in session, that day: "let's change the gate so that sessions can
        # run these but still have the protection this was designed for". So the text now names the
        # checked route and says a session may run it. A raw `git worktree remove` is still denied,
        # exactly as before, and -Force stays the user's: no -Force command is printed.
        #
        # THE -Path LINE IS PRINTED ONLY WHEN THE PRIMARY'S remove.ps1 DECLARES IT
        # (Test-ScriptDeclaresParameter). Otherwise the text says that script predates the route, and the
        # sibling family keeps the -Name line it had.
        #
        # THIS BRANCHES THE REMEDY STRING ONLY. Which worktrees rule 3d refuses is untouched, and no
        # allow or deny decision reads $isSibling, $isManaged or $pathRoute -- which is what makes a
        # misclassification cheap here and not in rule 3c. FAILURE DIRECTIONS, pinned by test: a
        # junction or UNC spelling breaks the sibling prefix match and classifies NOT-sibling, which
        # costs the prune-merged.ps1 line and nothing else, because the -Path line takes the resolved
        # path either way. A managed tree misread as NOT managed is handed a -Path line the engine's
        # script refuses by its own check; the reverse costs a route.
        $govLeaf = Split-Path $govWt.Display -Leaf
        $sibPrefix = "$($govWt.Compare)-"
        $isSibling = $victimTop -and $victimTop.StartsWith($sibPrefix, [System.StringComparison]::Ordinal) -and
                     -not $victimTop.Substring($sibPrefix.Length).Contains('/')
        $isManaged = $victimTop -and ($victimTop -match '/\.claude/worktrees(/|$)')
        # THE PRIMARY ITSELF IS NOBODY'S TO REMOVE. Git never removes a main worktree and the script
        # refuses it by name, so printing the -Path line for it would hand the reader a dead end.
        $isPrimary = $victimTop -and [string]::Equals($victimTop, $govWt.Compare, [System.StringComparison]::Ordinal)
        $pathRoute = (-not $isManaged) -and (-not $isPrimary) -and
                     (Test-ScriptDeclaresParameter $govWt.Display 'remove.ps1' 'Path')
        # NAME the directory rather than printing `<directory-name>`. The gate has just resolved the
        # path; leaving the caller to substitute a placeholder into a command is a second chance to get
        # it wrong, and it is the reason the own-tree branch was unrunnable for the sibling family too.
        $sibName = if ($isSibling) { (Split-Path $victimTopRaw -Leaf).Substring($govLeaf.Length + 1) } else { $null }
        # QUOTED, every argument, through the shared command helper (BACKLOG #1035/#1040). The path comes
        # from the operator's allowlist, $sibName from a directory leaf and the victim from git, and a
        # space in any of them -- an ordinary thing on Windows -- makes the line exit 64 before the
        # parameter is ever bound. Measured: with a primary at `<tmp>/Pri mary` the unquoted form dies
        # with "The argument '<tmp>/Pri' is not recognized as the name of a script file"; quoted, the
        # identical line exits 0. The not-sibling line used to be a raw `git -C "..." worktree remove
        # "..."` in DOUBLE quotes, which expand `$( )`; it is gone, and nothing replaced it with git.
        $removeScriptQ = Get-SafeForCommand $govWt.Display -Suffix '\scripts\worktree\remove.ps1'
        $victimTopMsg = Get-SafeForMessage $victimTopRaw
        $removeCmd = if ($pathRoute) {
            "pwsh -NoProfile -File $removeScriptQ -Path $(Get-SafeForCommand $victimTopRaw)"
        }
        elseif ($isSibling) {
            "pwsh -NoProfile -File $removeScriptQ -Name $(Get-SafeForCommand $sibName)"
        }
        else { '' }
        # One sentence, said in two of the texts below.
        $predatesWhy = "The remove.ps1 in $govMsg predates ``-Path``, the route that checks a tree before removing it"
        # Why there is no command, for the two shapes that get none. Prose, so it is folded, not quoted.
        $noRouteWhy = if ($isPrimary) {
            @"
THIS IS THE PRIMARY CHECKOUT, AND NOTHING REMOVES IT. Git refuses to remove a main worktree, and
    so does every script here. Every other worktree of this repository hangs off it.
"@
        }
        elseif ($isManaged) {
            @"
THIS GATE NAMES NO SCRIPT FOR THIS TREE, and that is deliberate. It is under .claude/worktrees,
    where the Claude Code harness puts a session or a subagent. The occupancy check behind
    ``remove.ps1 -Path`` reads the directory a session was LAUNCHED in, and a subagent's tree is
    recorded under its parent's, so the check would read it as empty. prune-merged.ps1 skips it for
    the same reason.
"@
        }
        else {
            @"
THERE IS NO CHECKED ROUTE FOR THIS TREE YET.
    $predatesWhy,
    and prune-merged.ps1 skips anything that is not a <repo>-<name> sibling. Updating that checkout
    brings the route.
"@
        }
        # The sibling family KEEPS prune-merged.ps1 and that is not politeness: it is dry-run by default,
        # it consults occupancy, and it re-reads its fence immediately before each removal. A test pins
        # that it is still offered here.
        $pruneBullet = if ($isSibling) {
            @"
  * Cleaning up merged worktrees is a maintenance job with its own dry-run-by-default tool. Run it and
    READ what it proposes before applying anything:
        pwsh -NoProfile -File $(Get-SafeForCommand $govWt.Display -Suffix '\scripts\worktree\prune-merged.ps1')

"@
        }
        else { '' }
        $routeBullet = if ($pathRoute) {
            @"
  * A FINISHED tree has a checked route, and a session may run it. It makes checks this gate cannot,
    at least these: the tree holds no uncommitted or untracked work, and no session is recorded in
    it. Build caches such as .venv and node_modules go with the tree unchecked. It removes the
    directory and never the branch. Run exactly this line, with no other switch:
        $removeCmd
  * IF THE SCRIPT REFUSES, STOP. Tell the user what it refused and why, in its own words. A refusal
    is final for a session, save one case: on this session's own tree, a refusal that lists only
    regenerable cache directories may be re-run once with -Force, under the three conditions in
    docs\WORKTREES.md, "Remove one". Otherwise -Force is the user's switch, and so is any other route.
"@
        }
        elseif ($isSibling -and -not $isManaged) {
            @"
  * $predatesWhy,
    so there is no checked single-tree route yet. If this tree must go now, tell the user: "I want
    the worktree $victimTopMsg removed, and the checked route is not in that checkout yet."
"@
        }
        elseif ($isPrimary) {
            @"
  * $noRouteWhy
    If the whole checkout is to go, that is the user's decision, and it is not a worktree operation.
"@
        }
        else {
            @"
  * $noRouteWhy
    Removing $victimTopMsg is the user's decision. Tell them so. They run ``git worktree remove``
    from outside it, and nothing there checks whether a session is still in it.
"@
        }
        # The own-tree text: the removal runs from OUTSIDE, after this session, by whoever is there.
        $ownRouteLines = if ($pathRoute) {
            @"
session ends." The removal runs from OUTSIDE this tree, by the user or by a session
    standing somewhere else. It checks the tree first and removes the directory, never the branch:
        $removeCmd
    Whoever runs it adds no other switch. If it refuses, that is final for a session, save the
    cache-only case for a session's own tree in docs\WORKTREES.md, "Remove one".
"@
        }
        elseif ($isSibling) {
            @"
session ends." Removal is theirs to run from OUTSIDE this tree:
        $removeCmd
"@
        }
        elseif ($isPrimary) {
            @"
session ends." That is theirs to decide.
    $noRouteWhy
"@
        }
        else {
            @"
session ends." Removal is theirs to decide and to run, from OUTSIDE this tree, with
    ``git worktree remove``. Nothing there checks whether a session is still in it.
    $noRouteWhy
"@
        }

        if ($isSelf) {
            Write-Deny -Rule "3d" -Detail "git worktree $wtVerb (own worktree)" -Reason @"
BLOCKED: 'git worktree $wtVerb $victimMsg' acts on THE WORKTREE THIS SESSION IS RUNNING IN.

This is not somebody else's tree and nothing here says it is. git would refuse it too -- you cannot remove
the worktree you are standing in -- but this gate runs BEFORE git, so you would have got a confusing
failure from the hook rather than a clear one from git.

There is no version of this you can run from here. Removing your own checkout mid-session deletes the
files you are working on, and the removal has to happen from OUTSIDE this tree, after the session ends.

What to do instead:
  * Finish and COMMIT anything you still want. A commit survives the tree being deleted; a dirty tree
    does not.
  * Then say so, in these words: "I am finished in $victimMsg and it can be removed once this
    $ownRouteLines
  * If you only wanted to leave it, just stop using it -- an unused worktree costs disk, not correctness.
"@
        }
        else {
            Write-Deny -Rule "3d" -Detail "git worktree $wtVerb" -Reason @"
BLOCKED: 'git worktree $wtVerb $victimMsg' acts on a worktree of $govMsg that is NOT the tree
this session is running in. This gate cannot tell whether another session is using it -- it has no
occupancy or authorship signal -- so it refuses the raw git command rather than guess.

If it IS in use, removing it deletes that session's WORKING TREE and any uncommitted work in it. There
is no undo for the uncommitted half, and the session using it finds out when its next file read fails.
That asymmetry is why the default is refusal even though the tree may well be abandoned.

THE BRANCH SURVIVES, and this refusal used to say otherwise. ``git worktree remove`` does not touch the
branch -- deleting one is a separate act (``remove.ps1 -Name <dir> -DeleteBranch``, or ``git branch -d`` by
hand). So anything COMMITTED there is still reachable by name after the tree is gone; it is the dirty
tree that is unrecoverable. Overstating the harm is not a safe error in a refusal: a reader who knows
git spots that the gate is wrong about git, and a control that is wrong about its own subject is the
one people route around.

What to do instead:
$routeBullet
$pruneBullet  * To find out whether a worktree is still in use, look rather than delete:
        $listCmd
"@
        }
    }

    # The verb must be a whole SUBCOMMAND. `\bmerge\b` is not enough: a hyphen counts as a word boundary,
    # so it also matches the `merge` inside `merge-base` and `merge-tree` -- both of which are READ-ONLY
    # and are exactly what a session should be using instead of a checkout. Require the verb to end at
    # whitespace or end-of-string, and list `cherry-pick` before `merge` so the alternation prefers it.
    # `[^|;&]*?` keeps the scan inside one command, so `git log | grep reset` is not a false positive.
    $verbs = 'cherry-pick|checkout|switch|reset|restore|stash|clean|rebase|merge|revert|am|apply'
    # The verb hunt, spelled once for the three loops below that read it.
    $verbHunt = "\bgit(\.exe)?\b[^|;&]*?\s(?<verb>$verbs)(?=\s|$)"

    # Scan SEGMENT BY SEGMENT (Get-ScannableSegments): per line, with quoted spans blanked, plus the
    # contents of any interpreter argument recursed into, then the same again per LOGICAL line where a
    # quoted span crosses a newline (BACKLOG #1429). A verb must come from a git invocation on the
    # same segment and outside inert quotes, or prose supplies it.
    # Evaluate EVERY verb-bearing segment, not just the first. `git -C ../x checkout main ; git checkout
    # main` has two invocations and only the second touches this tree; stopping at the first match judged
    # the wrong one. Deny on the first segment whose target set contains a governed tree.
    $verb = $null ; $verbLine = $null ; $targetRaw = $cwdRaw ; $root = $null
    # True once some segment's target had to be INFERRED (from cwd or a cd) rather than stated with `-C`.
    # An explicit `-C` is authoritative about which repository git acts on, so the in-text fallback below
    # must not second-guess it -- `cd <primary> && git -C <sibling> rebase` acts on the sibling, and
    # denying it because the primary's path appears in the `cd` is a false positive.
    $anyInferredTarget = $false
    # Set when a HEAD-moving verb reaches a governed repository through a REPOSITORY token alone
    # (BACKLOG #1869); see the block inside the loop. Kept apart from $root because the harm differs:
    # the tree is untouched, and the deny text must say what does move.
    $headRoot = $null ; $headVerb = $null
    foreach ($seg in (Get-ScannableSegments $cmd (Get-HostConvention $tool))) {
        # Match a git invocation however it is spelled: git, git.exe, or an absolute path to either.
        if ($seg.Scan -cnotmatch $gitInvocation) { continue }
        if ($seg.Scan -cnotmatch $verbHunt) { continue }
        $segVerb = $Matches['verb']

        # Everything BEFORE the git invocation on this line. A `cd` is honoured only from here -- reading
        # it from the whole command made the resolver order-blind (see Get-GitTargetCandidatesRaw).
        $at = [regex]::Match($seg.Raw, $gitInvocation)
        $segPrefix = $(if ($at.Success) { $seg.Raw.Substring(0, $at.Index) } else { "" })

        # THE PATTERN IS THE SHARED ONE, not an inline copy of it; the reading is unchanged.
        if ($seg.Raw -cnotmatch (Get-GitDashCPattern)) { $anyInferredTarget = $true }

        # Path parsing runs on the RAW line, never on the blanked scan string: the blanking that stops a
        # commit message supplying a verb would also erase the path. Deny if ANY candidate is governed --
        # a `--work-tree` elsewhere does not stop the cwd's repo being mutated.
        $cands = @(Get-GitTargetCandidatesRaw $seg.Raw $segPrefix $cwdRaw)
        if (-not $verb) {
            $verb = $segVerb ; $verbLine = $seg.Raw
            if ($cands.Count -gt 0) { $targetRaw = $cands[0] }
        }
        foreach ($c in $cands) {
            $hit = Test-GovernedEitherForm $c $cwdRaw
            if ($hit) { $root = $hit ; $verb = $segVerb ; $verbLine = $seg.Raw ; $targetRaw = $c ; break }
        }
        if ($root) { break }

        # THE REPOSITORY TOKEN, FOR A HEAD-MOVING VERB ONLY (BACKLOG #1869). The candidate list above
        # withholds `--git-dir` and `GIT_DIR` from this rule, correctly for the TREE: they select the
        # repository and not the working tree, so `git --git-dir=<governed>/.git clean -fd` from an
        # ungoverned cwd leaves the governed files alone and must keep passing. But the same token DOES
        # decide whose HEAD a HEAD-moving verb moves. `git --git-dir=<governed>/.git checkout <branch>`
        # from an ungoverned cwd repoints the governed HEAD and leaves its files where they were, so a
        # co-tenant standing in the primary sees modifications it never made. That was ALLOWED; the
        # split below closes it without handing the token back to the tree-only verbs.
        #
        # THE SAME OWNERSHIP GATE RULE 3c USES. The promoted token counts only when THIS invocation's
        # own window carries one, read off the blanked scan from the separator before the owning git
        # token up to the verb, so a `--git-dir` in a commit message or on an earlier command in the
        # chain does not decide. A carried GIT_DIR (an earlier `export` or `$env:` assignment) is read
        # up to the verb, as rule 3c reads it up to the disarm.
        #
        # EVERY repository token the resolver returns is tried, not only the one git would use. A line
        # carrying tokens for two commands can therefore refuse on the other command's token. That is
        # a false deny, in the safe direction, and it is the price of never guessing which token wins.
        #
        # EVERY VERB ON THE SEGMENT IS JUDGED, not only the first one the loop above keys on. Reading
        # only the first let `git stash list && git --git-dir=<governed>/.git checkout <branch>` through,
        # because the tree-only `stash` was the verb this block saw.
        #
        # WHAT THIS DOES NOT COVER, read as "at least the following". Git verbs outside rule 3's list
        # that also write a ref (`symbolic-ref`, `update-ref`, `branch -f`, `commit`, `pull`) are not
        # judged here. A repository token naming a LINKED worktree's git dir (`<common>/worktrees/<name>`)
        # is refused with text that names the primary, which misdescribes whose HEAD moves. Every
        # resolver residual rule 3c already lists applies, such as a token value containing a space. A
        # GIT_DIR set by an earlier tool call is invisible.
        if (-not $headRoot) {
            foreach ($vm in @([regex]::Matches($seg.Scan, $verbHunt))) {
                $vGroup = $vm.Groups['verb']
                $vIdx = $vGroup.Index
                if (-not (Test-VerbMovesHead $vGroup.Value $seg.Scan.Substring($vIdx + $vGroup.Length))) { continue }
                # The shared window, without -SeparatorInToken, so this is the inline copy it replaced.
                $ownRepoToken = ((Get-OwnInvocationWindow $seg.Scan $vIdx).CmdWin -match '(?:^|\s)(--git-dir[=\s]|GIT_DIR=)')
                $carriedHead = Resolve-CarriedGitDir ($seg.Prior + $seg.Scan.Substring(0, $vIdx))
                if (-not ($ownRepoToken -or $carriedHead)) { continue }
                foreach ($c in @(Get-GitTargetCandidatesRaw $seg.Raw $segPrefix $cwdRaw -RepositoryOnly -ExplicitFirst:$ownRepoToken -CarriedGitDir $carriedHead)) {
                    $hit = Test-GovernedEitherForm $c $cwdRaw
                    if ($hit) { $headRoot = $hit ; $headVerb = $vGroup.Value ; break }
                }
                if ($headRoot) { break }
            }
        }
    }
    if (-not $verb) { return }

    # `cd <primary>; git checkout ...` and `pushd` defeat both of the above, so also treat any command
    # that NAMES a governed primary as targeting it -- but only where the target was inferred.
    if (-not $root -and $anyInferredTarget) {
        $normalized = ($cmd -replace '\\', '/').ToLowerInvariant()
        # Each root under BOTH path forms (BACKLOG #5454), the lexical one first, as the pre-#5454 gate
        # spelled it; a match under either denies.
        foreach ($r in @($rootsLexical) + @($rootsFolded)) {
            # Match the primary path only at a DIRECTORY BOUNDARY, never as a raw prefix substring. A
            # sibling worktree is named `<primary>-<task>`, so its path CONTAINS the primary's as a prefix
            # ('.../messagefoundry-ss-capture' starts with '.../messagefoundry'); a plain .Contains() then
            # falsely re-flagged a legitimate `git -C "<sibling>" merge` whose -C already resolved to a
            # NON-governed target above. The first lookahead rejects the characters that CONTINUE a
            # directory name ([a-z0-9_-] -> messagefoundry-ss, messagefoundry2, messagefoundry_x are all
            # different dirs): the primary substring is not a boundary there, so those siblings are allowed.
            #
            # `.` is the awkward case and needs the SECOND lookahead. Windows silently STRIPS a trailing
            # dot from a path component, so `cd <primary>.` actually resolves to the primary itself and a
            # `git checkout` there swaps the shared tree -- that MUST block. But `<primary>.old` is a
            # genuinely different directory that must NOT. So a dot can't simply live in the first reject
            # class (that re-introduced a FALSE NEGATIVE on the tree-swapping `<primary>.`) nor be omitted
            # from all of it (that re-introduced the `<primary>.old` FALSE POSITIVE). `(?!\.[a-z0-9_-])`
            # splits them: it fails the match only when the dot BEGINS a longer name component (`.old`),
            # while a dot followed by a real terminator (quote, space, `;`, EOL) passes both lookaheads and
            # matches -- so `<primary>.` is blocked and `<primary>.old` is allowed.
            #
            # Every character that genuinely TERMINATES the path in a real `cd <primary>; git checkout` --
            # a path separator, whitespace, a quote, `;` `&` `|` `)`, a bare trailing dot, or end-of-string
            # -- clears both lookaheads and still matches, so no real primary tree-swap slips through.
            #
            # THIRD lookahead (BACKLOG #308): honour the `.claude/worktrees/` subpath that Test-Governed
            # exempts. It is a raw ordinal regex, NOT the same test: it also exempts
            # `.claude/worktrees/<U+0301>x`, which Test-Governed governs. A linked worktree living
            # UNDER the primary is not the primary -- a git verb there swaps only its own tree -- but a
            # path separator clears both lookaheads above, so `<primary>/.claude/worktrees/<name>` matched and DENIED. That is
            # exactly where the Claude Code harness puts a worktree (both layouts, and which mechanism
            # makes each: the WHICH MECHANISM MADE THIS WORKTREE block above), so `cd <own worktree> &&
            # git rebase ...` -- the
            # most ordinary thing a session does -- was refused as if it were swapping the shared tree,
            # while the identical command with the path omitted was allowed: the block depended on how the
            # command was SPELLED, not on what it touched. Only this one subpath is exempt; the primary
            # itself and any OTHER path inside it (`<primary>/.claude/hooks`) still match and still deny.
            $boundary = [regex]::Escape($r.Compare) +
                '(?![a-z0-9_-])(?!\.[a-z0-9_-])(?!/\.claude/worktrees/)'
            # The mention must be a DIRECTORY-CHANGE ARGUMENT, not merely present in the command.
            #
            # Matching the path ANYWHERE made the verdict depend on what else the command happened to
            # say. Measured 2026-08-04, three times in one session, all from a worktree and all safe:
            # `git restore <two files>` denied as "would change the working tree of the SHARED PRIMARY"
            # because a later `cat <primary>/.git/mefor-coord/...` in the same compound command named the
            # primary. Isolating the identical git call was allowed instantly. Worse than the noise: the
            # refusal TEXT was wrong about what the command did, so the operator reading it was told the
            # primary was at risk when it never was -- and a gate that misdescribes the thing it blocked
            # trains people to route around it. This is the same defect #308 fixed for the nested-worktree
            # subpath, arriving through a different spelling.
            #
            # Narrowing is safe because the fallback has exactly one job, and because AT LEAST these
            # ways of aiming a git verb at the primary's TREE are resolved STRUCTURALLY before this
            # point and set $root without it: the cwd, an explicit `-C`, and `--work-tree` /
            # `GIT_WORK_TREE` (added to the candidate set above, which is why a RELATIVE
            # `--work-tree=../../..` still denies -- it never reaches this text scan). The fallback
            # exists solely for `cd <primary>; git checkout`, where the verb runs somewhere the hook
            # cannot observe because the directory changes mid-command. So require the directory
            # change, and the true positive is untouched while the false one disappears.
            #
            # READ THAT AS "AT LEAST THESE", NOT AS AN ENUMERATION. The sentence it replaces said
            # "every OTHER way", which makes a spelling nobody has enumerated read as already covered
            # (CLAUDE.md section 11, SDS-3.6) -- the same hedge rule 3d's own residual list carries.
            #
            # `--git-dir` AND `GIT_DIR` ARE NOT IN THAT SET AND MUST NOT BE. This line used to name
            # `--git-dir` among them, which was false in both directions: the resolver stopped emitting
            # it to this rule when the promotion was corrected, and putting it back is what produced a
            # false deny on an ordinary command. Those two tokens select the REPOSITORY; only the
            # working-tree pair decides which TREE a verb rewrites, which is the only thing this rule
            # asks. Measured by CONSEQUENCE with a paired control per verb, rather than by verdict, in
            # test_the_tokens_rule_3_excludes_really_cannot_move_a_governed_tree -- stated there once
            # rather than copied here, because two copies of a measurement drift apart independently.
            #
            # WHAT THE ALLOW DOES NOT SAY, because "allowed here" must not be read as "harmless". It is
            # scoped to the WORKING TREE and nothing wider. Two things it does not bound, both measured
            # on the shipped gate with a control. The index is pinned by the test named above; the HEAD
            # by test_a_repository_token_cannot_move_a_governed_HEAD_either and its neighbours:
            #
            #   THE INDEX. The same allowed command rewrites the named repository's index -- a file
            #   staged in the primary goes back to untracked after `git --git-dir=<primary>/.git reset
            #   --hard` runs from an ungoverned cwd.
            #
            #   THE HEAD, AND THIS WAS A LIVE FAIL-OPEN UNTIL BACKLOG #1869. `git --git-dir=<primary>/.git
            #   checkout <branch>` from an ungoverned cwd was ALLOWED, and it really moved the primary's
            #   HEAD while leaving its files where they were -- so a co-tenant session standing in the
            #   primary saw modifications it never made. The allow above is still scoped to the TREE;
            #   that shape is now refused by a VERB SPLIT inside the segment loop (Test-VerbMovesHead
            #   and the -RepositoryOnly resolver call), which hands the repository token back to rule 3
            #   for HEAD-moving verbs only. `clean` and `reset` with no commit named keep allowing
            #   through the same token; `checkout`, `reset <commit>` and the class B verbs deny. CLOSED
            #   FOR RULE 3's VERBS ONLY: other ref-writing verbs through the same token are a residual,
            #   named beside the split.
            #
            # DO NOT READ "rule 3b governs a HEAD" AS COVER FOR THIS. It is false for this token class;
            # 3b judges a linked worktree's HEAD, not a repository named by `--git-dir` from outside.
            # The verb split is what covers it, and only for a token naming a governed repository.
            #
            # Still deliberately conservative: `cd <primary>; cd <elsewhere>; git checkout` denies. Once a
            # command has stepped into the primary this hook stops reasoning about where it stepped next.
            $dirChange = '(?:^|[;&|(]|\s)(?:cd|chdir|pushd|set-location|sl)' +
                '(?:\s+(?:/d|-path|-literalpath))?\s+["'']?' + $boundary
            if ($normalized -match $dirChange) { $root = $r; break }
        }
    }
    # THE ADDED READINGS OF RULE 3 (BACKLOG #5642, #5655; see THE ADDED READINGS near the resolver).
    # Reached only where the first reading found nothing: EVERY verb-bearing invocation on EVERY segment,
    # each read from its own window off the scan, standing in its own line's chdir and, as a second
    # reading, in a chdir an earlier line made. The tree check runs over all of them first, then the
    # HEAD move through a repository token (#1869), and rule 3b last, after the first reading's own 3b
    # call below; so a line touching the primary and a linked worktree is refused with the primary's
    # text unless the first reading's 3b call refuses it first.
    $addedReads = @()
    if (-not $root -and -not $headRoot) {
        $addedReads = @(foreach ($seg in (Get-ScannableSegments $cmd (Get-HostConvention $tool))) {
            if ($seg.Scan -cnotmatch $verbHunt) { continue }
            # The raw map is built only where a branch switch needs its text (review round b62475f26d):
            # it re-runs the span scanner over the line.
            $map = $null
            if ($seg.Scan -cmatch '\s(?:checkout|switch)(?=\s|$)') { $map = Get-ScanRawIndexMap $seg }
            foreach ($vm in @([regex]::Matches($seg.Scan, $verbHunt))) {
                $vGroup = $vm.Groups['verb']
                $vIdx = $vGroup.Index
                # Rule 3b reads a branch switch's destination after the FIRST occurrence of its verb, so
                # it is handed the text from this invocation's verb on, never an earlier command's.
                $text = $(if ($null -ne $map) { $seg.Raw.Substring($map[$vIdx]) } else { $seg.Scan.Substring($vIdx) })
                $movesHead = Test-VerbMovesHead $vGroup.Value $seg.Scan.Substring($vIdx + $vGroup.Length)
                $carried = Resolve-CarriedGitDir ($seg.Prior + $seg.Scan.Substring(0, $vIdx))
                # THE OWNING GIT WORD, not the verb hunt's match start (review round f99d8271af): the hunt
                # crosses `( ) { }`, so in `if (git -C <o> diff) { git reset --hard }` it starts at the
                # first git and the reset read that command's `-C`.
                #
                # FLOORED AT THE VERB HUNT'S OWN START, AND BOTH ARE READ (review round 73e9b81f0a). The
                # owning-word pattern misses `/usr/bin/git`, `\git` and `git.cmd`, and then answered an
                # earlier command's git across `;`. The hunt's start never crosses `|;&`, so it is always
                # read; the owning word is read as well only where it lies after that start. Reading both
                # can only add a deny, so no shape the earlier head refused is allowed.
                $gitAts = @($vm.Index)
                $ownGit = Get-GitWordBefore $seg.Scan $vIdx
                if ($ownGit -gt $vm.Index) { $gitAts += $ownGit }
                $readings = @(foreach ($gitAt in $gitAts) { Get-InvocationReading $seg.Scan $vIdx -GitAt $gitAt -Prior $seg.Prior })
                foreach ($reading in $readings) {
                    $ownRepo = ($reading.Window -match '(?:^|\s)(--git-dir[=\s]|GIT_DIR=)')
                    [pscustomobject]@{
                        Verb  = $vGroup.Value
                        Text  = $text
                        Cands = @(Get-InvocationCandidates $reading $cwdRaw)
                        Repo  = @(if ($movesHead -and ($ownRepo -or $carried)) {
                                    Get-InvocationCandidates $reading $cwdRaw -RepositoryOnly `
                                        -ExplicitFirst:$ownRepo -CarriedGitDir $carried })
                    }
                }
            }
        })
        foreach ($addedRead in $addedReads) {
            foreach ($addedCand in $addedRead.Cands) {
                $hit = Test-GovernedEitherForm $addedCand $cwdRaw
                if ($hit) { $root = $hit ; $verb = $addedRead.Verb ; break }
            }
            if ($root) { break }
        }
        if (-not $root) {
            foreach ($addedRead in $addedReads) {
                foreach ($addedCand in $addedRead.Repo) {
                    $hit = Test-GovernedEitherForm $addedCand $cwdRaw
                    if ($hit) { $headRoot = $hit ; $headVerb = $addedRead.Verb ; break }
                }
                if ($headRoot) { break }
            }
        }
    }
    if (-not $root -and $headRoot) {
        # THE TREE IS NOT WHAT MOVES HERE, SO THE TEXT DOES NOT SAY IT IS. Rule 3's own refusal below
        # talks about the working tree; this one is the HEAD-only harm, and a refusal that misdescribes
        # what it blocked teaches people to route around the gate.
        $hDisplayQ = Get-SafeForCommand $headRoot.Display
        $hVerbMsg = Get-SafeForMessage $headVerb
        Write-Deny -Rule "3" -Detail "git $headVerb via repository token" -Reason @"
BLOCKED: 'git $hVerbMsg' names the SHARED PRIMARY's repository ($(Get-SafeForMessage $headRoot.Display)) through --git-dir or GIT_DIR, and would move that checkout's HEAD.

The files under the primary stay where they are, but its HEAD would name a different branch or commit.
Every session standing in that directory then sees modifications it never made, and nothing in its own
history explains them. Running from outside the primary does not change whose HEAD moves: the
repository token decides that, not the directory you are standing in.

What to do instead:
  * To BUILD, work in your own worktree, with no --git-dir or GIT_DIR pointing at the primary:
        pwsh -NoProfile -File $(Get-SafeForCommand $headRoot.Display -Suffix '\scripts\worktree\new.ps1') -Name <short-kebab-task-name>
  * To READ another branch WITHOUT moving anything, use the plumbing:
        git -C $hDisplayQ show <ref>:<path>        git -C $hDisplayQ log <ref>

If none of those fit, STOP and tell the user: "I need to move the primary checkout's HEAD and the
worktree gate blocked it." The primary's HEAD belongs to the user, not to a session.
"@
    }
    if (-not $root) {
        # Not the shared primary. It may still be a governed LINKED WORKTREE being hijacked onto an
        # existing branch, or having its HEAD moved from outside (rule 3b) -- Write-Deny + exit if so;
        # otherwise this returns and we allow.
        # Hand down the LINE the verb was found on and the tree already resolved from it, so 3b judges
        # the same command rule 3 did (including one recursed out of an interpreter argument). The
        # session cwd goes down too: 3b's class B needs to tell "another session's worktree" from "the
        # one I am standing in", and reading a script-scope variable inside the function would hide that
        # dependency from the reader of the call site.
        #
        # UNDER BOTH PATH FORMS (BACKLOG #5454), the lexical one first: Test-WorktreeHijack exits on a
        # deny, so a deny under either form is the verdict. Its git calls take raw paths and do not depend
        # on the form; only its comparisons and the rooted trees below do.
        $judgeKeyOf = {
            param([string]$v, [string]$t, [string]$w)
            $after = $(if ($hijackSwitchVerbs -contains $v) { $t -replace ('(?s)^.*?\b' + [regex]::Escape($v) + '\b'), '' })
            "$v`n$after`n$w"
        }

        # RULE 3b ON EVERY INVOCATION, the last of THE ADDED READINGS (computed above the HEAD-move
        # deny). Each reading's first candidate is the tree, as the first reading hands 3b $cands[0],
        # ROOTED against the session cwd first: Test-WorktreeHijack runs `git -C` on it from the hook's
        # own directory, so a relative `../<wt>` named nothing there. A branch switch is judged with its
        # own text, from the raw line where the scan maps back to it, so a quoted destination the scan
        # blanked (`'feat(x)'`) is still read. An identical judgement is not asked of git twice; a HEAD
        # move reads no text, so it is keyed on verb and tree alone.
        #
        # THE KEY IS WHAT Test-WorktreeHijack READS: the verb, the tree, and for a branch switch the text
        # after the verb's first occurrence, which is all its destination parse sees. The first reading's
        # own judgement seeds the set where its tree is already absolute, so an ordinary command in a
        # session's own worktree is not judged twice (review round b62475f26d). The set is per path form:
        # the rooted tree is the form's own.
        foreach ($hijackLexical in @($true, $false)) {
            Set-PathForm $hijackLexical
            Test-WorktreeHijack $verb $verbLine $targetRaw $cwdRaw
            $judged = @()
            if ($targetRaw -and [System.IO.Path]::IsPathRooted($targetRaw)) {
                $seedTree = Get-FullPathRaw $targetRaw $cwdRaw
                if ($seedTree -and [string]::Equals($seedTree, $targetRaw, [System.StringComparison]::Ordinal)) {
                    $judged += (& $judgeKeyOf $verb $verbLine $targetRaw)
                }
            }
            foreach ($addedRead in $addedReads) {
                if ($addedRead.Cands.Count -eq 0) { continue }
                $tree = Get-FullPathRaw $addedRead.Cands[0] $cwdRaw
                if (-not $tree) { $tree = $addedRead.Cands[0] }
                $judgeKey = & $judgeKeyOf $addedRead.Verb $addedRead.Text $tree
                if ($judged -ccontains $judgeKey) { continue }
                $judged += $judgeKey
                Test-WorktreeHijack $addedRead.Verb $addedRead.Text $tree $cwdRaw
            }
        }
        Set-PathForm $false
        return
    }

    $displayQ = Get-SafeForCommand $root.Display
    $display = Get-SafeForMessage $root.Display
    Write-Deny -Rule "3" -Detail "git $verb" -Reason @"
BLOCKED: 'git $(Get-SafeForMessage $verb)' would change the working tree of the SHARED PRIMARY checkout ($display).

Other sessions are standing in that directory right now. Switching its branch (or resetting, stashing or
cleaning it) swaps every file under them mid-task -- silently. This has already happened here: a session
checked out its own branch in the primary and left HEAD detached, and the tree other sessions were reading
became a different commit's tree.

You almost never need this:
  * To BUILD, work in your own worktree -- and you can create one from here:
        pwsh -NoProfile -File $(Get-SafeForCommand $root.Display -Suffix '\scripts\worktree\new.ps1') -Name <short-kebab-task-name>
  * To READ another branch WITHOUT touching any working tree, use the plumbing:
        git -C $displayQ show <ref>:<path>        git -C $displayQ ls-tree <ref>
        git -C $displayQ diff <ref>..<ref>        git -C $displayQ log <ref>
  * If the primary is genuinely broken (detached HEAD, wrong branch), REPAIR it rather than checking out
    by hand -- this is allowed, and it refuses if the tree is dirty:
        pwsh -NoProfile -File $(Get-SafeForCommand $root.Display -Suffix '\scripts\worktree\restore-primary.ps1')

If none of those fit, STOP and tell the user: "I need to change the primary checkout's branch and the
worktree gate blocked it." The primary's HEAD belongs to the user, not to a session.
"@
    } }
    }
    exit 0
}

# ---------------------------------------------------------------------------------------------------
# Rule 1 -- writing INTO the primary's working tree, from anywhere.
#
# ANOTHER GATE DEPENDS ON THIS ONE, and not for the reason the rest of this file talks about. Elsewhere the
# relationship is that this hook PROTECTS the ledger gate's inputs -- rule 3c refuses a core.hooksPath
# repoint, rule 1b refuses a write to alloc/. This is different and it runs the other way: the ledger gate's
# ownership check keys on the WORKTREE that allocated a number (scripts/hooks/ledger_check.py owns()), and
# that key is only meaningful because rule 1 makes each session build somewhere of its own. Before this gate
# existed the key was MEASURED broken -- co-tenant sessions in the shared primary all mapped to one worktree,
# so the check was a no-op between exactly the sessions it was meant to separate. See
# docs/LEDGER-GATE.md, "Ownership keying -- and why it works now": the two gates are a pair.
#
# WHY IT IS WRITTEN HERE rather than only there. That document states the dependency from the DEPENDENT's
# side, which is invisible from the side that can break it -- and breaking it does not look like breaking a
# gate. Widening what rule 1 governs disarms no hook and fails no test; it quietly turns owns() back into a
# no-op for the newly-ungoverned paths, and the ledger then merges clean and corrupts silently, which is the
# defect that registry exists to prevent (measured 3x: d1d0a5a, 5b7d046, 9f3483d). This is not hypothetical:
# the first cut of rule 1b's exemption widened rule 1 to the whole of .git/mefor-coord/ and exposed
# alloc/<kind>/<n>.json, so a Write could forge an allocation owns() would then authorise. It was caught by
# an adversarial review, not by any gate. So if you are about to widen this rule, that is the cost to price.
# ---------------------------------------------------------------------------------------------------
if ($tool -notin @("Write", "Edit", "MultiEdit", "NotebookEdit")) { exit 0 }

$target = [string]$hook.tool_input.file_path
if (-not $target) { $target = [string]$hook.tool_input.notebook_path }
if (-not $target) { exit 0 }   # unrecognized tool shape -> fail open

# cwd is used ONLY to root a relative path -- never as the thing being judged.
if (-not [System.IO.Path]::IsPathRooted($target)) {
    if (-not $hook.cwd) { exit 0 }
    $target = Join-Path ([string]$hook.cwd) $target
}

# ---------------------------------------------------------------------------------------------------
# Rule 1a -- the gate's OWN enforcement surface. The installed script and its allowlist live OUTSIDE
# every governed root, so Test-Governed returned $null for them and rule 1 allowed an Edit to either: one
# line written to the allowlist disarms the gate for every session on this machine, permanently and
# silently. The docstring's answer was that the kill switch is "deliberately NOT named in the deny
# message" -- obscurity over a file one `ls` away, and not a control.
#
# Scoped to ~/.claude/hooks/ ONLY, deliberately. settings.json is NOT covered: editing it is sanctioned
# work (the update-config skill exists to do exactly that), and blocking it would break a supported
# workflow to close a hole that requires a far more deliberate act than deleting a stray-looking text
# file. This closes the accident and the cheap route-around, which is all a guardrail is for.
#
# The installer is unaffected: it writes from a plain terminal via Set-Content/Copy-Item, which is a
# SHELL call and not an Edit, so no tool-argument rule sees it. That asymmetry is the point -- the human
# installs and removes the gate; a session may not.
# ---------------------------------------------------------------------------------------------------
# Match the two exact FILES, never their parent directory. Keying on the parent looked tidier and was
# wrong twice over: $ReposFile is a parameter that can point anywhere (under test it sits in a temp dir,
# where it swallowed every unrelated path), and ~/.claude/hooks/ also holds things this rule has no
# business governing. The surface worth protecting is precisely the kill switch and the script it arms.
#
# Two more files carry the gate's verdict for shell calls, so they are its surface too. The pinned
# shell-guard-dispatch.ps1 is the only dispatcher whose proof the account's shell entry trusts, and
# <account>/shell-guard-proof/ holds those proofs: a proof written there stands the entry down for that
# call. install-gate.ps1 states the protocol.
#
# RULES 1a, 1b AND 1 RUN ONCE PER PATH FORM (BACKLOG #5454), the lexical one first, inside the loop
# opened here and closed after rule 1's Test-Governed, so a deny under either form is the verdict and the
# lexical pass is the pre-#5454 rule 1 exactly. Rule 1b's exemption ends one pass (`continue`) rather
# than the hook. THE LOOP BODY IS NOT INDENTED, on purpose: it holds here-strings, whose closing `"@`
# must start a line.
$root = $null
foreach ($rule1Lexical in @($true, $false)) {
Set-PathForm $rule1Lexical
$gateFiles = @(
    (Get-ComparablePath $ReposFile)
    (Get-ComparablePath (Join-Path (Split-Path -Parent $ReposFile) "worktree_gate.ps1"))
    (Get-ComparablePath (Join-Path (Split-Path -Parent $ReposFile) "shell-guard-dispatch.ps1"))
) | Where-Object { $_ }
$targetCmp = Get-ComparablePath $target
# IsMatch, not -match: -match would leave $Matches set for every rule after this one.
$isProof = [regex]::IsMatch($targetCmp, '/\.claude[^/]*/shell-guard-proof(/|$)')
if ($targetCmp -in $gateFiles -or $isProof) {
    $surface = if ($isProof) {
        "That folder holds per-call proofs that the gate already ran: a file there stands the gate down for a shell`ncall. Only the project's shell-guard dispatcher writes them, so a session may not write here at all."
    } else {
        "That directory holds the installed hook, the dispatcher whose proofs it trusts, and its allowlist. The`nallowlist is the gate's kill switch -- a single edit there turns it off for every session on this machine,`nso a session may not write here at all."
    }
    Write-Deny -Rule "1a" -Detail $target -Reason @"
BLOCKED: this writes to the worktree gate's own enforcement surface ($(Get-SafeForMessage $target)).

$surface
This is not a file to fix in passing.

If the gate is genuinely wrong -- a false positive, a rule that needs changing -- fix it at the SOURCE and
re-install, which is a human act from a plain terminal:

    scripts\hooks\worktree_gate.ps1        the rule you want to change
    scripts\worktree\install-gate.ps1      installs it (refuses to run inside Claude Code)

If you need it OFF right now, say so and let the user decide, in these words: "I want the worktree gate
turned off and I need you to do it." Do not disable it yourself.
"@
}

# ---------------------------------------------------------------------------------------------------
# Rule 1's ONE EXEMPTION -- <primary>/.git/mefor-coord/, the cross-session coordination state.
#
# Rule 1 says its subject is the primary's WORKING TREE, but it decides that by prefix-matching the
# primary's path STRING, and for one whole subtree those are different questions with different answers:
# nothing under <primary>/.git/ is in the working tree at all, because git forbids a tracked path
# component named `.git`. So the sessions writing exactly where they are DESIGNED to write -- announce
# delivery receipts at .git/mefor-coord/announce/sent/<session-id>.tsv, and the coordination handoff
# documents beside them, in the git COMMON dir all 46 worktrees share -- were refused by the rule that
# protects the tree those files are not in.
#
# Measured from this gate's own deny log (~/.claude/hooks/worktree-gate.log) on 2026-08-05: rule 1 had
# fired 18 times since it started keeping receipts, and HALF of those firings were this one false positive
# -- 9 Write denies on .git/mefor-coord/ paths, from 7 DISTINCT worktrees, 2026-08-02..2026-08-05. A
# count, not an intuition, the same way the 29% in the docstring above is what keyed this gate to the
# target path instead of the cwd. Read the RATIO and not the count: both numbers are live and still
# climbing (a 9th record arrived while this fix was under review). And it was never only the receipts --
# only 3 of the 9 were announce receipts; the rest were handoff documents, some at the state root and some
# under handoff/, under names nobody could have enumerated in advance. The whole state ROOT was
# unreachable, so an allowlist of filenames would have re-broken the next one.
#
# NARROWED TO mefor-coord/ ALONE -- never the common dir, never all of .git/. core.hooksPath is UNSET in
# this repo, which makes <primary>/.git/hooks/ the LIVE hook directory for every worktree at once: a
# Write to .git/hooks/pre-commit disarms the commit-time ledger, claim and secret-leak gates for every
# session on this machine, which is the exact blast radius rule 3c refuses for the `git config
# core.hooksPath` spelling of the same move. Rule 1's over-broad prefix is what blocks the ORDINARY
# drive-letter spelling of that write, and no other rule blocks it at all -- so exempting .git/ wholesale
# would trade a false positive for a hole. .git/config and every other path under .git/ therefore stay
# denied, and the trailing separator is required so a sibling named .git/mefor-coordX cannot match its
# way in.
#
# THAT LAST SENTENCE IS NOT A GUARANTEE, and it was measured, so state the limit here rather than let the
# next reader infer a stronger one. The prefix match is LEXICAL -- [System.IO.Path]::GetFullPath never
# touches the filesystem -- and it covers the drive-letter spelling only. Two other spellings of the SAME
# target are allowed today: an extended-length \\?\C:\... or a UNC admin-share \\localhost\C$\... path
# normalises to //?/c:/... or //localhost/c$/... , which matches no root at all (verified against this
# hook, both spellings live on this box); and a reparse point created INSIDE this exempt subtree keeps the
# exempt prefix while the write lands wherever the junction points. Both are PRE-EXISTING, both apply to
# every governed path and not just .git/, and both need a SHELL command to set up -- which is the route the
# docstring already says this gate cannot see, so neither is an escalation and neither argues for widening
# or narrowing the exemption. Closing them means folding both prefixes in Get-ComparablePath, which moves
# rules 3/3b/3c/3d too and belongs in its own change with its own tests.
# UPDATED 2026-11-18: that fold has since landed (BACKLOG #1071) and now covers the DOS-device `\\.\C:\`
# spelling too (BACKLOG #5454), so the two prefix spellings above compare as the drive-letter path. The
# reparse point stays open; Get-ComparablePath's docstring lists what else the fold does not cover.
#
# IT LIVES IN RULE 1 AND NOT IN Test-Governed, even though its shape is identical to the
# .claude/worktrees/ exemption already sitting there. Rule 3 feeds the SESSION'S cwd through
# Test-Governed, and `cd <primary>/.git/mefor-coord && git reset --hard` resolves GIT_DIR to the primary
# and swaps the shared working tree -- exempting this path inside Test-Governed would open that bypass to
# buy back a write. Rule 1 judges a WRITE TARGET, so only rule 1 gets the carve-out. The public fork of
# this gate reached the same split from the other direction: it carries a separate Test-GovernedSharedDir
# for rules 3c/3d precisely because the .claude/worktrees/ exemption gives the wrong answer once the blast
# radius is the shared .git.
#
# Matched on the ALREADY-CANONICALISED target, so a traversal back out of the exempt subtree --
# <primary>/.git/mefor-coord/../../messagefoundry/api/app.py -- resolves into the working tree and still
# denies (verified, along with the ./.. and x/../.. spellings). Get-ComparablePath returns "" on a path it
# cannot resolve, which matches nothing here and falls through to Test-Governed, i.e. to the behaviour this
# block did not exist to change.
# ---------------------------------------------------------------------------------------------------
# Rule 1b -- the MACHINE-READ state inside that exemption, which stays denied.
#
# mefor-coord/ is not inert data, and describing it as "the cross-session coordination state" invites
# exactly that reading. At least three of this repo's own gates read files in here as AUTHORITY, and each of
# them decides from ONE field or ONE file's existence, so a hand-written copy is indistinguishable from a
# real one:
#
#   alloc/<kind>/<n>.json         ledger_check.py owns() authorises an ADR/BACKLOG number by comparing the
#                                 `worktree` field ALONE, so a written file IS an allocation -- which
#                                 re-opens the clean-merging ledger corruption measured 3x (d1d0a5a,
#                                 5b7d046, 9f3483d) that this registry exists to prevent. Nothing
#                                 downstream catches the forgery either: --ci skips the rule outright
#                                 (`elif not self.ci and not self.owns(...)`).
#   alloc/*/.floor-highwater      two ONE-WAY ratchets. alloc.ps1's Get-Floor takes Max(computed,
#   alloc/*/.boundary-highwater   previous) forever -- its own comment records this happening by accident,
#                                 ratcheting a clone from 316 to a fabricated 990 no later run could undo
#                                 -- and a boundary above the constant makes alloc.ps1 REFUSE TO ALLOCATE
#                                 for every session in the clone, with a printed remedy that sends the
#                                 operator to edit PUBLIC_BACKLOG_FLOOR in source.
#   claims/<item>.json            claim_check.py compares `worktree` alone. A Write can name ANY worktree,
#                                 which claim.ps1 cannot -- it only ever writes its own repo and refuses to
#                                 overwrite a sibling's claim. So a Write does not merely forge a claim, it
#                                 TRANSFERS a live one, and the rightful holder's next -Take reports
#                                 "already claimed by another session": the exact duplicate build the
#                                 registry exists to stop.
#   overlap-cache/<hash>.json     overlap.ps1 trusts it as data for 60s, bounded only against a future
#                                 stamp and a root/HEAD mismatch. A `rows: []` payload makes collision_gate.ps1
#                                 read "RESOLVED, and nobody else is touching it" and ALLOW with no
#                                 additionalContext -- indistinguishable from a real all-clear, which is
#                                 the silent-green failure that gate was built to remove.
#   gate-unresolved/*.stamp       suppresses that gate's "could NOT check this edit" notice for 30 minutes.
#                                 Freshness is LastWriteTime, which a Write sets to now, so the existing
#                                 future-stamp bound does not see it.
#   locks/*.lock                  the cross-session mutex (Enter-CoordLock, scripts/coord/lock.ps1).
#   test-slots/*.lock             the pytest port-slot mutex (tests/conftest.py); a live PID written into
#                                 slots 0..N-1 saturates it for every concurrent test run on the box.
#   announce/OFF                  a documented REPO-WIDE kill switch -- announce-session.ps1 gates the
#                                 whole hook on its existence, so ONE Write stops every session announcing
#                                 itself, silently and with no receipt naming who did it. Same shape as
#                                 rule 1a's "one line written to the allowlist disarms the gate for every
#                                 session on this machine", and the reason that rule exists.
#
# This costs ZERO measured true positives: none of the 9 logged coord denies touches any of these (3 were
# announce receipts, the rest handoff documents), and every one of them is written by its own script
# through a shell call, which rule 1's tool set never observes. announce/ therefore stays exempt apart from
# the OFF switch -- announce/sent/ is where the hook itself tells the model to append its receipt.
#
# TWO MECHANISMS, AND THE ORDER MATTERS. The named list above exists for its REMEDY: it can tell a blocked
# session the one command that legitimately writes that registry, which a generic refusal cannot. But a list
# cannot carry a completeness claim -- see the backstop below, which is what actually makes this rule closed
# under addition, and which is there because this directory defeated enumeration twice in one review. Names
# for the error message, SHAPE for the guarantee. If you add a registry here, add it to the list so the
# refusal stays useful; the shape rule already denied it before you got there.
#
# ITS OWN DENY TEXT, not rule 1's. Rule 1 says "make a worktree and re-issue the edit there", and that
# remedy is WRONG here: these paths live in the git COMMON dir, so they are the SAME file seen from every
# worktree, and a session sent to try again in a fresh one would loop. A gate that misdescribes what it
# blocked trains people to route around it (rule 3's note above records that happening).
# ---------------------------------------------------------------------------------------------------
$targetCmp = Get-ComparablePath $target
# RULE 1b'S SUBJECTS ARE EVERY COORDINATION ROOT, NOT ONLY THE LOCAL ONE (docs/COORD-SHARED-ROOT.md).
# Seats, mail, claims and allocations may live on a SHARED root, an SMB share both PCs reach. Rule 1 never
# governed that path (it is not under any primary checkout), so before this the gate let a write tool
# hand-write claims/<item>.json there: the exact transfer rule 1b refuses locally. So the shared root is a
# rule 1b subject too, and ONLY rule 1b's: an unarmed write there falls through to the rest of the gate
# exactly as before, rather than taking the local root's exit-0 exemption. Every verdict this changes
# moves ALLOW to DENY.
#
# READ LEXICALLY, WITH NO NETWORK CALL: $env:MEFOR_COORD_ROOT, then each governed root's
# .git/mefor-coord/root.toml (scripts/coord/coord-root.ps1 is the resolver; this copy is inline because
# the gate runs from a user-scope COPY that cannot dot-source the repo). A mapped drive letter whose
# DisplayRoot is that share is folded onto it too, so the Z: spelling of a UNC root is caught. NOT
# covered, stated rather than implied: the same server reached by another name (an IP for a hostname,
# an FQDN), and a junction pointing into the share.
$coordRoots = [System.Collections.Generic.List[object]]::new()
foreach ($r in $roots) {
    $coordRoots.Add([pscustomobject]@{ Prefix = "$($r.Compare)/.git/mefor-coord/"; Shared = $false })
}
$sharedSpellings = [System.Collections.Generic.List[string]]::new()
if (-not [string]::IsNullOrWhiteSpace($env:MEFOR_COORD_ROOT)) { $sharedSpellings.Add($env:MEFOR_COORD_ROOT.Trim()) }
foreach ($r in $roots) {
    $rootToml = Join-Path $r.Display '.git/mefor-coord/root.toml'
    try {
        if (Test-Path -LiteralPath $rootToml -PathType Leaf) {
            foreach ($line in [System.IO.File]::ReadAllLines($rootToml)) {
                if ($line -match "\A\s*shared_root\s*=\s*'([^']+)'") { $sharedSpellings.Add($Matches[1].Trim()); break }
            }
        }
    } catch { }
}
# A shared spelling that EQUALS, CONTAINS or sits INSIDE a governed root is a misconfiguration, never a
# real share: honoured, it would put every worktree's source files under rule 1b's shape backstop and
# refuse all code writes with a message about coordination state. It is ignored here; the resolver's
# own refusal is what reports it.
foreach ($spelling in $sharedSpellings) {
    $cmp = Get-ComparablePath $spelling
    if (-not $cmp) { continue }
    $overlaps = $false
    foreach ($r in $roots) {
        if ($cmp -eq $r.Compare -or
            $r.Compare.StartsWith("$cmp/", [System.StringComparison]::Ordinal) -or
            $cmp.StartsWith("$($r.Compare)/", [System.StringComparison]::Ordinal)) { $overlaps = $true; break }
    }
    if (-not $overlaps) { $coordRoots.Add([pscustomobject]@{ Prefix = "$cmp/"; Shared = $true }) }
}
$targetSpellings = [System.Collections.Generic.List[string]]::new()
if ($targetCmp) { $targetSpellings.Add($targetCmp) }
# The UNC spelling can only match a Shared entry, so with none there is no drive to look up.
if (@($coordRoots | Where-Object { $_.Shared }).Count -gt 0 -and $targetCmp -match '^([a-z]):/') {
    try {
        $drive = Get-PSDrive -Name $Matches[1] -PSProvider FileSystem -ErrorAction Stop
        if ($drive.DisplayRoot -and $drive.DisplayRoot.StartsWith('\\')) {
            $unc = Get-ComparablePath ($drive.DisplayRoot.TrimEnd('\') + '\' + $targetCmp.Substring(3))
            if ($unc) { $targetSpellings.Add($unc) }
        }
    } catch { }
}
$coordMatch = $null
foreach ($cr in $coordRoots) {
    foreach ($tc in $targetSpellings) {
        if ($tc.StartsWith($cr.Prefix, [System.StringComparison]::Ordinal)) {
            $coordMatch = [pscustomobject]@{ Root = $cr; Rest = $tc.Substring($cr.Prefix.Length) }
            break
        }
    }
    if ($coordMatch) { break }
}

if ($coordMatch) {
    # ORDINAL, EXPLICITLY, on both this match and the denylist's below. The one-argument
    # String.StartsWith overload compares under the CURRENT CULTURE, which SKIPS collation-ignorable
    # characters -- measured on this host, "<root>/.git/mefor-coord`u{200D}/evil".StartsWith("<root>/.git/
    # mefor-coord/") is True by default and False ordinally. Both operands are already casefolded and
    # slash-normalised by Get-ComparablePath, so ordinal is strictly what these comparisons already mean,
    # and the comment above earns the word "required" only under it. It matters most on rule 1b: a
    # culture-sensitive denylist decides membership of a SECURITY list by collation, which is not a
    # property anyone auditing this file would think to check.
    $rest = $coordMatch.Rest

    # CLASSIFY THE FILE THE WRITE LANDS ON, NOT THE SPELLING. `foo.json:bar.md` names an NTFS ALTERNATE
    # DATA STREAM of foo.json, and every classifier below would otherwise read the STREAM's name instead of
    # the file's: the single-file entries compare the whole remainder (`overlap-cache.json:x.md` is not
    # equal to `overlap-cache.json`, so the named list misses it) and GetExtension returns `.md`, so the
    # shape backstop then reads a registry as a document. The DIRECTORY entries (alloc/, claims/) survived
    # only because they match a path PREFIX, which a suffix does not disturb -- so the two spellings anyone
    # would test first were the two that looked fine.
    #
    # Measured, and not inert: `announce/OFF:x.md` and `overlap-cache.json:x.md` were both ALLOWED, and an
    # ADS write to a MISSING base CREATES the base with an empty default stream. announce-session.ps1 arms
    # its repo-wide kill switch on `Test-Path .../OFF` alone, so that one spelling silenced every session
    # in the repo through the rule added to prevent exactly that. What it could NOT do is forge alloc/ or
    # claims/ CONTENT, because an ADS write leaves the default stream untouched -- the reachable harm is
    # arming an existence-checked switch and squatting a name against an exclusive-create allocator.
    #
    # $rest is a REMAINDER, never a rooted path, so it carries no drive letter and the first colon can only
    # be a stream separator. Strip from there and judge the base: a registry keeps its real extension and
    # denies, while a stream on a genuine document stays a document.
    #
    # THE COLON IS ONE MEMBER OF A SET, AND AT LEAST THE FOUR LAYERS BELOW COVER IT -- record which does
    # what, because they fail independently and this line is only one of them. This is not a census of
    # the set: tests/test_worktree_gate.py pins the spellings each layer is known to deny. Win32 maps MANY spellings onto ONE file:
    # measured on this box, `OFF.`, `OFF` with a trailing space, `OFF::$DATA` and `OFF:x.md` each create the
    # single file `OFF`, and announce-session.ps1 arms its kill switch on that file's existence alone.
    #
    #   trailing dot / trailing space  Get-ComparablePath ran GetFullPath first and canonicalisation ALREADY
    #                                  collapsed them -- `announce/OFF.` and `announce/OFF ` both arrive here
    #                                  as `announce/off`. They never reach this line and need not. This is
    #                                  PLATFORM behaviour, not ours, and .NET has changed trailing dot/space
    #                                  handling across versions: measured on pwsh 7.6.3 / .NET 10.0.9, twice,
    #                                  by two sessions independently. That is why the eight spelling tests
    #                                  exist rather than this comment alone -- if the runtime ever stops
    #                                  collapsing, they fail loudly and the failure reads as "the platform
    #                                  moved", which is diagnosable, instead of "the gate broke".
    #   a stream NOT named like a doc  the shape backstop below already denies it: GetExtension yields
    #                                  `.json::$data`, or nothing at all, and neither is in the allowlist.
    #                                  That covers `::$DATA`, the canonical default-stream alias.
    #   a stream named like a doc      THIS LINE, and only this line. `OFF:x.md` is the one spelling that
    #                                  flips to ALLOW when the strip is removed, because GetExtension then
    #                                  reports `.md` and the backstop waves it through.
    #   a colon the searches disagree on  THE DISAGREEMENT TEST ($streamUnclear) below, and only it. The
    #                                  ordinal search finds a colon before a combining mark that the
    #                                  culture search misses, so `handoff/x.md:<U+0301>y` strips to a
    #                                  document and the backstop below would ALLOW it. The culture search
    #                                  left it whole and it was denied, so the disagreement denies it.
    #                                  THIS LAYER PROTECTS NO REGISTRY that is known: its one measured
    #                                  spelling is a stream on a document, the shape the strip allows
    #                                  for `handoff/x.md:y`. It exists so that making the search ordinal
    #                                  removes no deny the culture search gave, not because the deny is
    #                                  shown to guard anything.
    #
    # The split was MEASURED by reverting each layer, not reasoned about, and the first draft of this comment
    # got it wrong in the safe-looking direction: it credited the strip with the `::$DATA` cases, which it
    # does not cover. A control whose comment overstates which mechanism protects what is the compensating
    # control resting on a false premise that section 11 forbids -- doubly so when it flatters the code.
    #
    # So do NOT also trim trailing dots and spaces here. It would be dead code today and, worse, a SECOND
    # definition of canonicalisation sitting beside the platform's -- the two would drift and the divergence
    # would be invisible. Rely on GetFullPath for what it does, and handle only what it demonstrably leaves.
    # Raised by a sibling session that predicted the colon-free spellings would slip past the named list;
    # they do not, but nothing had recorded WHY, and an unstated premise under a security control is the
    # thing section 11 forbids. tests/test_worktree_gate.py pins all four spellings against both layers.
    #
    # This is "what turns off the thing I am deferring to" applied to GetExtension. The question came from a
    # sibling session that had just found `--ignore-other-worktrees` disabling the git guard its own rule
    # deferred to; the same question against this rule's classifier produced the spelling above.
    # The [char] overload, which is ordinal. The string overload is culture, and a colon followed by
    # a combining mark is not found by it, so `announce/OFF:<U+0301>x.md` kept its stream suffix and
    # read as a document (measured 2026-10-21).
    $colon = $rest.IndexOf([char]':')
    # WHERE THE TWO SEARCHES DISAGREE, THE BACKSTOP DENIES. Ordinal alone would also strip the colon in
    # `handoff/x.md:<U+0301>y`, which the culture search missed and the backstop therefore denied, and
    # read it as `.md`. Denying every remainder they disagree on keeps both denies.
    $streamUnclear = $colon -ne $rest.IndexOf(':')
    if ($colon -ge 0) { $rest = $rest.Substring(0, $colon) }

    # Name is matched as the WHOLE remainder or as a prefix ending in a separator, so `alloc` catches
    # alloc/adr/0162.json without catching a document called alloc-notes.md. Both sides are already
    # casefolded by Get-ComparablePath, which is why `announce/off` matches the real `announce/OFF`; the
    # prefix form matters there too, because announce-session.ps1 only Test-Paths the name, so a DIRECTORY
    # created by writing a file beneath it arms the kill switch just as well as a file does.
    $armed = $null
    foreach ($entry in @(
        @{ Name = "alloc"
           What = "the ledger gate's ADR/BACKLOG allocation registry (and its one-way floor ratchets)"
           # `<adr-or-backlog>`, NOT `<adr|backlog>`. A '|' on a command-form line is a PIPE in both
           # shells, so Protect-CommandLines drops it -- correctly, because it cannot tell an author's
           # placeholder from an injected separator. That turned this remedy into `-Kind <adrbacklog>`:
           # measured, and caught by inventory rather than by any test, which is why every Fix string in
           # this table is now pinned against what is actually EMITTED. A placeholder can always be
           # spelled without a metacharacter; a backstop with an exception carved into it is not one.
           Fix  = 'pwsh -NoProfile -File scripts\coord\alloc.ps1 -Kind <adr-or-backlog> -Title "<title>"' }
        @{ Name = "claims"
           What = "the claim gate's registry of who is building which BACKLOG item"
           Fix  = 'pwsh -NoProfile -File scripts\coord\claim.ps1 -Take <item> -Note "<what>"' }
        @{ Name = "locks"
           What = "the cross-session lock directory"
           Fix  = 'dot-source scripts\coord\lock.ps1 and call Enter-CoordLock -- it holds the file open' }
        @{ Name = "test-slots"
           What = "the pytest port-slot mutex"
           Fix  = 'run pytest; tests/conftest.py takes and releases a slot for you' }
        @{ Name = "gate-unresolved"
           What = "the collision gate's unresolved-notice throttle"
           Fix  = 'let scripts\hooks\collision_gate.ps1 stamp it; writing one HIDES its warning' }
        @{ Name = "overlap-cache"
           # -LiveOnly, because that is the walk collision_gate.ps1 runs and <key>.live.json is the file
           # it reads; a bare -Refresh rewrites only <key>.json, which the gate never reads.
           What = "the collision gate's peer-overlap input (per querying worktree, <key>.live.json from a -LiveOnly walk, which the gate reads, and <key>.json from a full walk)"
           Fix  = 'pwsh -NoProfile -File scripts\coord\overlap.ps1 -Refresh -LiveOnly' }
        @{ Name = "announce/off"
           What = "the REPO-WIDE announce kill switch"
           Fix  = 'ask the user -- silencing announcements for every session is their decision, not yours' }
    )) {
        if ($rest -eq $entry.Name -or
            $rest.StartsWith("$($entry.Name)/", [System.StringComparison]::Ordinal)) { $armed = $entry; break }
    }

    # THE BACKSTOP, and the reason the list above is not sufficient on its own. The list is an ENUMERATION,
    # and this directory has now been measured to defeat enumeration twice over: an adversarial pass by three
    # independent readers found seven machine-read surfaces the first cut of this exemption had missed, and
    # then simply LISTING the directory's real contents turned up an eighth that all three had also missed --
    # announce/<session-id>.json, whose `state` field announce-session.ps1 reads to decide whether a session
    # has finished announcing (state `settled` or `exhausted` exits the hook outright). Writing one into a
    # PEER's marker silences that peer permanently, which is announce/OFF's harm aimed at one session and
    # harder to notice; announce/cwd-<hash>.stamp does the same for thirty minutes. An eighth found that way
    # is evidence there is a ninth, so the completeness claim has to come from a rule and not a list --
    # section 11's "prefer 'at least' to an enumeration", applied to code.
    #
    # So invert the default for everything the list does not name. The two populations are cleanly separated
    # by SHAPE, verified against the real directory: every legitimate session write is a document or a
    # receipt (`.md` handoffs at two depths, `.txt` for handoffs/backfill-baseline.txt, `.tsv` for
    # announce/sent/ and announce/receipts/), and every machine-read surface is `.json`, `.stamp`, `.lock`,
    # or extensionless (`announce/OFF`, `alloc/*/.floor-highwater`). This costs ZERO measured true positives
    # -- all 9 logged coord denies are `.md` or `.tsv` -- and it means the NEXT registry added here is denied
    # the day it appears rather than the day somebody remembers to update a list. Add it to the list anyway,
    # for the precise remedy; the shape rule is what holds until then.
    # ORDINAL membership (Array.IndexOf): a match exempts, and the culture `-notin` read `.m<U+00AD>d`
    # as `.md`.
    if (-not $armed -and ($streamUnclear -or
        [array]::IndexOf([string[]]@(".md", ".txt", ".tsv"), [System.IO.Path]::GetExtension($rest)) -lt 0)) {
        $armed = @{
            What = "a file under $(if ($coordMatch.Root.Shared) { 'the shared coordination root' } else { '.git\mefor-coord\' }) that is not a handoff document or a delivery receipt," +
                   " so this gate treats it as machine-read coordination state"
            Fix  = "if you meant to leave a NOTE, name it .md (or .txt); if you meant to append a delivery" +
                   " receipt, that is announce\sent\<session-id>.tsv"
        }
    }

    # The local root's unarmed documents keep rule 1's exemption. The shared root never had one to keep.
    # `continue`, not `exit 0` (BACKLOG #5454): the exemption ends THIS path form's pass, and the other
    # form still judges the write, so an exemption only one form reads cannot remove the other's deny.
    if (-not $armed -and -not $coordMatch.Root.Shared) { continue }

    if ($armed) { Write-Deny -Rule "1b" -Detail $target -Reason @"
BLOCKED: this writes $($armed.What), which $(if ($coordMatch.Root.Shared) { 'another gate, on this PC or on any other PC sharing this root,' } else { 'another gate on this machine' }) reads as AUTHORITY ($(Get-SafeForMessage $target)).

$(if ($coordMatch.Root.Shared) { "Handoff documents and delivery receipts on the shared coordination root are allowed, but only by SHAPE:
a .md or .txt document, or a .tsv receipt. This path is" } else { "Handoff documents and delivery receipts under .git\mefor-coord\ ARE exempt from rule 1 -- that is what the
exemption is for -- but they are exempt by SHAPE: a .md or .txt document, or a .tsv receipt. This path is" })
neither. It lives in $(if ($coordMatch.Root.Shared) { 'the SHARED coordination root, read by every session on every PC' } else { 'the git COMMON dir' }) -- ONE file, shared by every
worktree at once -- and the gate that reads it decides from a single field, or from the file merely
existing, so a hand-written copy is indistinguishable from a real one. That is how a write here forges an
allocation the allocator never issued, transfers a claim whose holder still believes it is theirs, or turns
a gate green with nothing behind it. Creating a worktree does NOT help: the same path resolves to the same
shared file from there.

Do this instead:

    $($armed.Fix)

If the state itself is WRONG -- a stale claim, a ratchet left high by an earlier accident -- say so and let
the user decide, naming the file and the change you want. Do not hand-edit it, and do not route around this
with a shell command; that only removes the record of which session did it.
"@ }
}

$root = Test-Governed $targetCmp
if ($root) { break }
}
# End of the rule 1 path-form loop opened above $gateFiles.
Set-PathForm $false
if (-not $root) { exit 0 }

$display = Get-SafeForMessage $root.Display

# Point the session at worktrees that ALREADY exist before it makes another one. Without this, every retry
# mints a fresh worktree and the machine fills up with them.
#
# $root.Display, NOT $display: `git -C` must take the RAW value. $display is the PROSE fold, which
# collapses tabs and truncates past 400 characters -- the same class of mistake this file already warns
# about twice for the LOWERCASING fold, arriving through the other helper.
$worktrees = @()
try {
    $worktrees = @(
        Invoke-GitRead @('-C', $root.Display, 'worktree', 'list', '--porcelain') |
            Select-String -Pattern '^worktree (.+)$' |
            ForEach-Object { $_.Matches[0].Groups[1].Value } |
            # `$root` is the PSCustomObject from Test-Governed, NOT a string -- comparing a path to it was
            # always -ne, so the filter never removed anything and the PRIMARY ITSELF was listed first under
            # "REUSE one if it is yours", displacing a real worktree off the 8-item cap below. The one part
            # of this hook whose entire job is steering the next action was steering it back at the tree we
            # had just refused. Compare against the canonicalised form.
            Where-Object { -not [string]::Equals((Get-ComparablePath $_), $root.Compare, [System.StringComparison]::Ordinal) }
    )
} catch { $worktrees = @() }

$worktreeHint = if ($worktrees.Count -gt 0) {
    "`n`nWorktrees that already exist -- REUSE one if it is yours before creating another:`n" +
    (($worktrees | Select-Object -First 8 |
        ForEach-Object { "    $(Get-SafeForMessage $_)" }) -join "`n")
} else { "" }

Write-Deny -Rule "1" -Detail $target -Reason @"
BLOCKED: this write targets the SHARED PRIMARY checkout ($display), where concurrent sessions collide.
This is a hard gate. Re-issuing the same edit will fail again -- do not retry it, and do not route around
it with a shell command; that only hides the collision. That this gate inspects only Write/Edit/MultiEdit/
NotebookEdit is its SCOPE and not its rule -- the rule is the CONJUNCTION of one of those tools and a
target path in the primary's WORKING TREE -- so a write that lands in that tree by any other route breaks
the same rule; it is not permitted by this rule either, merely unobserved.

You are NOT blocked from working. Writes to any linked worktree, to the scratchpad, or to any other repo
are allowed FROM THIS SESSION -- you do not need to relocate, cd, or restart. Only the primary's own
working tree is off limits. Do one of these:

  A) BUILD IN A WORKTREE (the normal path). Create one, then re-issue your edit against an ABSOLUTE path
     inside it:
         pwsh -NoProfile -File $(Get-SafeForCommand $root.Display -Suffix '\scripts\worktree\new.ps1') -Name <short-kebab-task-name>
     It prints the worktree path. It gets its own branch off a freshly fetched origin/main, and its own
     .venv, so tests there run against that code.

  B) RESCUE WORK ALREADY IN THE PRIMARY. If the primary's tree is already dirty, move it wholesale
     rather than re-doing it:
         pwsh -NoProfile -File $(Get-SafeForCommand $root.Display -Suffix '\scripts\worktree\rescue.ps1') -Name <short-kebab-task-name>

  C) If neither fits -- e.g. the change genuinely belongs in the primary -- STOP and tell the user
     exactly that, in these words: "The worktree gate blocked a write to the primary checkout and I
     need you to decide." Do not attempt to disable the gate.$worktreeHint
"@
