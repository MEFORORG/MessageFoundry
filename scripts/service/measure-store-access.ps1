# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Measure whether the NSSM service account and the provisioning operator can both open one
    SQLite store, in a given order. CI measurement for ADR 0183 Amendment A, Wave 0 (BACKLOG #1136).

.DESCRIPTION
    ADR 0163 consequences 1 and 2 read MessageStore.open as re-securing the SQLite trio (the .db
    and its -wal/-shm sidecars) to the CURRENT user alone on every open, with inheritance removed.
    If that reading holds, whichever identity opens a fresh store first becomes its only principal,
    and the other identity is locked out. The first-run account hid this before Wave 2, because the
    service created its own account inside its own process. ADR 0183 Amendment A retired that
    account, which makes `provision-admin` the only way in, so Wave 0 measured FILE ACCESS in both
    orders before anything was deleted. This script is that measurement. It fixes nothing.

    -Order ProvisionFirst
        1. The operator (the identity running this script) provisions a fresh store through
           `messagefoundry provision-admin --email`, via _provision_admin's own open path. The
           ONLY patch is the password reader: a hosted runner has no terminal.
        2. The NSSM service starts under the default virtual account, NT SERVICE\<ServiceName>.
        3. The operator signs in over https as the provisioned administrator and gets a session.

    -Order StartFirst
        1. The service starts on a fresh store. It creates the store and is REFUSED by the ADR 0167
           gate: before Wave 2 because the bootstrap account it minted had no notification address,
           and since Wave 2 because no Administrator exists at all. The gate runs after the store is
           opened and its user table read, so the refusal text in the service log is the proof that
           the service opened it. Either refusal counts here; this arm measures file access.
        2. The operator opens that store through the same CLI path. Before Wave 2 `provision-admin`
           declined, because the bootstrap account was an enabled Administrator; since Wave 2 it
           provisions. Either outcome is reached only after the store opened, so it is the proof
           that the operator opened it.
        3. The service is started again and must reach the same refusal, which proves it can still
           open the store after the operator's open. If step 2 instead PROVISIONED (no bootstrap
           account existed), the gate would pass, so the proof is /health and sign-in. If step 2
           FAILED, the service is restarted anyway as a control, and the run reports whether that
           restart logged the refusal.

    -Order StartFirstEndToEnd (ADR 0183 Amendment A, Wave 2: AC-11 and AC-13 across two identities)
        The start-first flow an operator now meets, with no outcome left open.
        1. The service starts on a fresh store and MUST be refused for want of an Administrator,
           and the refusal MUST name `provision-admin`. A refusal for a missing address instead means
           the start created an account nobody named, which is the retired default coming back.
           The data directory must hold no bootstrap-admin.txt.
        2. The operator runs `provision-admin --email` against that store and MUST succeed. A
           decline there means an enabled Administrator was already in a store no operator had
           provisioned, which is the same regression seen from the other side.
        3. The service is started again and must serve, and the operator must sign in as the
           administrator just provisioned.

    THE SERVICE IDENTITY IS CHECKED, NOT ASSUMED. The SCM's configured run-as account must be
    NT SERVICE\<ServiceName>, and every process sampled under the service must run as it. Where the
    engine is up (provision first), the sample must include the engine process itself.

    WHAT A RED MEANS. A red that carries the store-access attribution (Get-Attribution) names an
    identity and lists, for each file of the trio, its entries and whether any grants that identity
    read and write. That list is a READING of the DACL, not an access check. It is tagged
    [STORE ACCESS] when the service log or the probe output has a line matching $OpenErrorPattern,
    and [NOT SHOWN TO BE STORE ACCESS] otherwise. Which reds carry it is in the script; at least a
    red for a start the ADR 0167 gate let go on, where a refusal was expected, does not.

    CONFINEMENT. Opening is half of the question; the other half is the property ADR 0163's
    restriction exists for. Test-Resecured reads each trio file present and goes RED on one that
    inherits, is owned outside SYSTEM, BUILTIN\Administrators, the service account and the
    operator, or grants anyone outside them. It runs only where the script calls it, which is not
    after every open: at least the control reopen, and an open whose step logged no proof, are not
    checked.
    A GREEN CAN BE CONDITIONAL, and says so: store.py only logs when it cannot restrict a file, so a
    restriction warning in the service log or the CLI output prints GREEN (CONDITIONAL) with a warning.

    The start gates are satisfied with synthetic values: a store key minted by `gen-key`, an SMTP
    relay on loopback that nothing listens on (the start gates read configuration only; nothing
    connects at start), bounded retention, and deny-by-default egress. Sign-in stays REQUIRED.

    Run elevated on a disposable Windows host, as the windows-service-smoke CI job does. It
    installs and uninstalls the service and creates -DataDir from scratch.

    IT REFUSES TO START, BEFORE IT DELETES OR WRITES ANYTHING, when the host already holds what it
    would take over (BACKLOG #7216). At least these refuse, each naming its cause and remedy:
      - a service named -ServiceName that is registered, that Windows has marked for deletion and
        not yet removed, or whose registry key cannot be read. It is read again just before the
        install, so at least one registered before that second read is refused too.
      - -DataDir, or a folder that this run or the installer writes into and re-owns, already
        existing: the folders beside -DataDir with -settings or -secrets after its name, and the
        config folder under the temp directory, w0-store-access-config-<Order>.
      - a -DataDir that is a volume root, which has no folder beside it for the settings file.
      - another service already holding the display name install-service.ps1 sets, read from the
        installer's own DisplayName line. Windows requires display names to be unique, so a
        different -ServiceName does not get around it. A preflight that cannot run refuses too.
    It never deletes -DataDir or those folders, so every run leaves them behind. A second run is
    refused until they are removed by hand if it reuses the same -DataDir (its folder, -settings
    or -secrets is left) OR the same -Order (its w0-store-access-config-<Order> is left), even with
    the other changed. It does delete and recreate its work folder under the temp directory,
    w0-store-access-<Order>, whoever made it, without checking it.
    The preflight narrows the window but does not close it. This script creates -DataDir, the
    settings folder and the config folder without -Force just before use, which refuses one that is
    already there by then, but a folder created between that check and the create can still be
    adopted. It does not create the secrets folder: the installer creates that one, with its own
    checks, after the preflight read it as absent.
    The cleanup at the end uninstalls a registration of -ServiceName only when this run reached its
    install. It does not prove the run's install made that registration: one registered by
    something else after the second read above, or after an install that failed before it
    registered anything, would be uninstalled too. It then waits for the registration to be gone,
    and one still there, registered or only marked for deletion, reds THIS run, so the next run on
    the host is not the first to find it.

    IT RE-OWNS AND LOCKS FOLDERS OUTSIDE -DataDir, and does not undo that. It runs
    install-service.ps1 with -LockConfigDir and with -ProjectRoot set to this checkout, so the
    installer re-owns, removes inheritance from, and grants SYSTEM and Administrators full control
    and the service account read on, at least the config folder this script writes under the temp
    directory, the settings folder beside -DataDir, and this checkout's existing environments
    folder. That grant replaces entries only for the principals it names, so an explicit read entry
    an earlier run left for another service account (an earlier arm's, or the smoke's
    NT SERVICE\MessageFoundry) can remain on the environments folder, and the installer then warns
    that it did not finish locking the config. The installer also makes and locks the secrets
    folder beside -DataDir. This script has no host check of its own, so nothing but this
    text keeps it off a workstation.

.PARAMETER Order
    ProvisionFirst, StartFirst or StartFirstEndToEnd.

.PARAMETER DataDir
    A data directory this run creates. It must not exist, and must not be a volume root; see the
    refusals above.

.PARAMETER ServiceName
    The service to install, measure and uninstall. No service of that name may be registered, or
    marked for deletion, when the run starts or when the install begins.

.EXAMPLE
    .\measure-store-access.ps1 -Order ProvisionFirst -DataDir C:\ProgramData\MessageFoundry-w0-provision-first
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet("ProvisionFirst", "StartFirst", "StartFirstEndToEnd")][string]$Order,
    [Parameter(Mandatory)][string]$DataDir,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]*\z', Options = 'None')][string]$ServiceName = "MessageFoundry",
    [string]$AppExe,
    [int]$Port = 8765,
    [int]$MllpPort = 2699,
    [int]$WaitSeconds = 120,
    # Handed to install-service.ps1, which checks the nssm.exe it keeps there against the pin and
    # refuses one anybody but an administrator can replace. Every nssm call below runs that copy,
    # never the one on PATH (BACKLOG #2442).
    # An empty value would resolve to the current directory, so it is refused here.
    [ValidateNotNullOrEmpty()][string]$NssmDir = "$env:ProgramFiles\MessageFoundry\nssm"
)

$ErrorActionPreference = "Stop"
# Absolute before anything consumes it: install-service.ps1 resolves a relative -DataDir against
# $PWD, while the operator's CLI runs from the repository root, so a relative path here would put
# the two identities on two different stores.
$DataDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataDir)
$NssmDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NssmDir)
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$ServiceIdentity = "NT SERVICE\$ServiceName"
$Operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$DbPath = Join-Path $DataDir "messagefoundry.db"
$LogDir = Join-Path $DataDir "logs"
$CertPath = Join-Path $DataDir "api-generated-cert.pem"
# The folder the service settings file goes in, beside -DataDir. A volume-root -DataDir is refused
# before this is used, since 'D:\' would give the drive-relative 'D:-settings'.
$SettingsDir = "$($DataDir.TrimEnd('\'))-settings"
# The SCM's key for each registered service, read by Get-RegistrationState.
$ServicesKey = "HKLM:\SYSTEM\CurrentControlSet\Services"
$Username = "w0admin"
$Email = "w0-admin@example.invalid"
# The ADR 0167 gate's own words (messagefoundry/api/app.py, _assert_security_notice_is_deliverable),
# and the words provision_first_administrator declines with (messagefoundry/auth/service.py). If
# either is reworded, the arm goes RED on a missing proof rather than passing on a stale one.
# $GateRefusal is the clause the gate's no-Administrator and no-address branches both open with, so
# the file-access arms prove the service read the user table whichever of the two fired. The gate's
# Vault-transit refusal carries none of $GateRefusal, $NoAdminRefusal and $ProvisionHint (see
# Wait-ForGateRefusal). $NoAdminRefusal and $ProvisionHint are the no-Administrator branch alone,
# which StartFirstEndToEnd requires (ADR 0183 Wave 2, AC-11); $NoAdminRefusal is in it only when no account record failed its integrity seal.
$GateRefusal = "no enabled Administrator"
$NoAdminRefusal = "no enabled Administrator exists"
$ProvisionHint = "provision-admin --username"
# The words that make it a REFUSAL. The skipped-gate WARNING and the warn-mode line carry
# $GateRefusal too, and the engine goes on to start after either. Test-GateRefusalLine requires
# $StartRefused and the clause on one line.
$StartRefused = "refusing to start"
# The openings of the gate's lines that let a start go on, at least these three in app.py: the
# skipped-gate warning, the warn-mode line, and the warning that the gate could not run (a Vault
# transit outage while the gate is not enforcing). The third does not carry $GateRefusal, so this is
# searched for on its own. A regex, matched as is.
$GateLetStart = "the engine is starting with the notice gate skipped: |PHI instance with no deliverable security-notice recipient: |the security-notice gate could not run: "
$ProvisionDecline = "already has an enabled Administrator"
$OpenErrorPattern = "unable to open database file|Access is denied|PermissionError|OperationalError"
# store.py logs these and carries on; each means that open did not restrict the trio as it tried to
# (a DACL it could not read falls back to the owner-only rewrite, which is the Wave 0 lockout).
$RestrictFailPattern = "could not restrict|could not determine current user|could not read this process's account from its token|could not read the DACL|could not render the DACL|restricted owner-only"
$EngineImages = @("python.exe", "pythonw.exe", "messagefoundry.exe")

$Failures = New-Object System.Collections.ArrayList
$Readings = New-Object System.Collections.ArrayList
$Conditions = New-Object System.Collections.ArrayList
$OwnersSeen = @{}
# The engine processes whose run-as account was READ in the current serving phase. Reset per phase,
# so an earlier phase's sample cannot vouch for a later engine.
$PhaseEngineOwners = New-Object System.Collections.ArrayList
$CurrentPhase = "setup"

function Format-Annotation([string]$Text) {
    # GitHub workflow-command data must escape these three, or a multi-line message is cut at the
    # first newline and the rest prints as ordinary log lines nobody reads as part of the annotation.
    return $Text.Replace("%", "%25").Replace("`r", "%0D").Replace("`n", "%0A")
}

function Add-Failure([string]$Message) {
    [void]$Failures.Add($Message)
    Write-Host "::error title=ADR 0183 Wave 0 ($Order)::$(Format-Annotation $Message)"
}

function Add-Reading([string]$Message) {
    [void]$Readings.Add($Message)
    Write-Host "READING: $Message"
}

function Add-Condition([string]$Message) {
    [void]$Conditions.Add($Message)
    Write-Host "CONDITION: $Message"
}

function Get-Excerpt([string]$Text, [int]$Max = 400) {
    $flat = ($Text -replace "\s+", " ").Trim()
    if ($flat.Length -gt $Max) { return $flat.Substring(0, $Max) + " ..." }
    return $flat
}

function New-SyntheticPassword {
    <#
      Synthetic and per run: never a literal in the repository, never printed, never on argv.
      Each candidate goes through the probe's `screen` mode, which applies the policy provision-admin
      applies, loaded the way it loads it. An unscreened random 32-character string holds a shipped
      context word, almost always "hl7", in about one draw in 1,900, and provision-admin refuses it:
      merge group 36766996620 went red that way on 2026-09-30. Exit 3 means the screen refused this
      candidate, so draw again; any other failure means the screen itself broke, so stop.
    #>
    param([string]$ForUsername, [string]$ForDbPath, [hashtable]$Environment)
    $maxAttempts = 16
    $secrets = $Environment.Clone()
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $bytes = New-Object byte[] 48
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            $rng.GetBytes($bytes)
            $candidate = (([Convert]::ToBase64String($bytes)) -replace "[^A-Za-z0-9]", "").Substring(0, 32)
            # Masked before the probe runs, since the probe's output is echoed to the log.
            if ($env:GITHUB_ACTIONS -eq "true") { Write-Host "::add-mask::$candidate" }
            $secrets["MEFOR_W0_ADMIN_PASSWORD"] = $candidate
            $r = Invoke-OperatorCli -Arguments @("screen", $ForUsername, $ForDbPath) -Secrets $secrets
            if ($r.Code -eq 0) { return $candidate }
            if ($r.Code -ne 3) {
                throw "the password screen failed (exit $($r.Code)): $(Get-Excerpt $r.Text)"
            }
        }
    } finally { $rng.Dispose() }
    # A clause no 32-character alphanumeric string can meet (a longer minimum, a symbol rule) lands
    # here on every draw, so name what the last draw was refused for.
    throw "no synthetic password cleared the policy in $maxAttempts attempts; the last: $(Get-Excerpt $r.Text)"
}

function Get-Sid([string]$Account) {
    try {
        return ([Security.Principal.NTAccount]$Account).Translate(
            [Security.Principal.SecurityIdentifier]).Value
    } catch { return $null }
}

function Get-ServiceSids {
    # The virtual account plus groups a service token carries that could appear on a DACL: Everyone,
    # Authenticated Users, SERVICE, Users, LOCAL and NT SERVICE\ALL SERVICES.
    #
    # THIS LIST IS TOO WIDE FOR WRITE ACCESS SINCE install-service.ps1 SET A RESTRICTED SERVICE SID
    # (vault BACKLOG #2702). The service still READS through every group here. It WRITES only through
    # its own SID and Everyone of these. So where a trio file is writable only through one of the
    # other groups, the attribution below reports write access the service does not have. Not
    # narrowed here: the read and write halves would need separate lists, and no run has shown the
    # change. Read an attribution with that in mind.
    $sids = @("S-1-1-0", "S-1-5-11", "S-1-5-6", "S-1-5-32-545", "S-1-2-0", "S-1-5-80-0")
    $own = Get-Sid $ServiceIdentity
    if ($own) { $sids += $own }
    return $sids
}

function Get-OperatorSids {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sids = @($id.User.Value)
    foreach ($g in $id.Groups) { $sids += $g.Value }
    return $sids
}

function Get-DataBits([int]$Rights) {
    <#
      Reduce an ACE's access mask to the two bits an open for writing needs: 1 = ReadData, 2 = WriteData.
      Generic rights are mapped, because a raw mask carrying GENERIC_ALL (0x10000000), GENERIC_READ
      (0x80000000) or GENERIC_WRITE (0x40000000) sets neither bit yet grants both.
    #>
    $v = [long]$Rights
    if ($v -lt 0) { $v += 4294967296 }
    $bits = $v -band 3
    if ($v -band 268435456) { $bits = $bits -bor 3 }
    if ($v -band 2147483648) { $bits = $bits -bor 1 }
    if ($v -band 1073741824) { $bits = $bits -bor 2 }
    return [int]$bits
}

function Get-TrioReport {
    <#
      For each file of the trio: absent, or its owner, whether inheritance is removed (protected),
      its entries, and whether the entries naming $Identity (through $IdentitySids) allow both read
      and write data without a matching deny. A DACL the caller cannot read is reported as such,
      because an identity refused READ_CONTROL on the file is itself the finding.
    #>
    param([string]$Identity, [string[]]$IdentitySids)
    $need = 3
    $lines = @()
    $missing = @()
    foreach ($suffix in "", "-wal", "-shm") {
        $f = "$DbPath$suffix"
        $name = Split-Path -Leaf $f
        if (-not (Test-Path -LiteralPath $f)) { $lines += "$name absent"; continue }
        try {
            $acl = Get-Acl -LiteralPath $f
        } catch {
            $lines += "$name DACL unreadable by $Operator ($($_.Exception.Message))"
            $missing += $name
            continue
        }
        $aces = @()
        $allowed = 0
        $denied = 0
        foreach ($rule in $acl.Access) {
            $sid = "$($rule.IdentityReference)"
            try {
                $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            } catch { }
            $kind = if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { "DENY " } else { "" }
            $aces += "$kind$($rule.IdentityReference):$($rule.FileSystemRights)"
            if ($IdentitySids -notcontains $sid) { continue }
            $bits = Get-DataBits ([int]$rule.FileSystemRights)
            if ($kind) { $denied = $denied -bor $bits } else { $allowed = $allowed -bor $bits }
        }
        $grantsRw = (($allowed -band $need) -eq $need) -and (($denied -band $need) -eq 0)
        $verdict = if ($grantsRw) { "grants $Identity read+write" }
                   elseif ($allowed -ne 0) { "names $Identity WITHOUT read+write" }
                   else { "NO entry for $Identity" }
        $lines += ("$name owner=$($acl.Owner) protected=$($acl.AreAccessRulesProtected) " +
            "aces=[$($aces -join '; ')] $verdict")
        if (-not $grantsRw) { $missing += $name }
    }
    return New-Object PSObject -Property @{ Text = ($lines -join " | "); Missing = $missing }
}

function Get-LogMatches {
    <#
      Lines matching $Pattern in the service logs. Top level only by default: earlier phases are moved
      into subdirectories, so a match there belongs to this phase. Read through Get-Content, which
      opens with read-write sharing, because NSSM may still hold the file open for writing; a reader
      that hit a sharing violation here would return nothing and turn a success into a timeout.
    #>
    param([string]$Pattern)
    if (-not (Test-Path -LiteralPath $LogDir)) { return @() }
    $files = @(Get-ChildItem -LiteralPath $LogDir -File -Filter "*.log")
    $found = @()
    foreach ($f in $files) {
        $lines = @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)
        if ($lines.Count -gt 0) { $found += @($lines | Select-String -Pattern $Pattern) }
    }
    return $found
}

function Get-Attribution {
    <#
      The attribution text a red appends: which trio files carry no read+write grant for $Identity,
      whether the log or $Output has an open-failure line, and the trio itself.
    #>
    param([string]$Identity, [string[]]$IdentitySids, [string]$Output)
    $trio = Get-TrioReport -Identity $Identity -IdentitySids $IdentitySids
    $files = if ($trio.Missing.Count -gt 0) { "Trio file(s) granting $Identity no read+write: $($trio.Missing -join ', ')." }
             else { "Every present trio file grants $Identity read+write, so the cause is probably NOT file access; read the output below." }
    $hits = @(Get-LogMatches $OpenErrorPattern | Select-Object -First 3 | ForEach-Object { Get-Excerpt $_.Line 240 })
    if ($Output -and $Output -match $OpenErrorPattern) { $hits += "probe output: " + (Get-Excerpt $Output 240) }
    # The KIND opens this attribution text, which the caller may put after its own words. Without
    # an open-failure line the tag says so: a refused start gate or a held port also fails to serve.
    $kind = if ($hits.Count -gt 0) { "[STORE ACCESS]" } else { "[NOT SHOWN TO BE STORE ACCESS]" }
    $log = if ($hits.Count -gt 0) { "Open-failure evidence: $($hits -join ' || ')." }
           else { "No open-failure line was found in the service log or the probe output." }
    $out = if ($Output) { " Output: $(Get-Excerpt $Output)." } else { "" }
    return "$kind $files $log Trio: $($trio.Text).$out"
}

function Show-Trio([string]$Label) {
    Write-Host "===== trio DACL after: $Label ====="
    foreach ($suffix in "", "-wal", "-shm") {
        $f = "$DbPath$suffix"
        if (Test-Path -LiteralPath $f) { & icacls $f | Out-Host } else { Write-Host "$f (absent)" }
    }
}

function Test-Resecured {
    <#
      After an identity's open, is the store still CONFINED -- the property ADR 0163's restriction
      exists for? A present trio file whose DACL it reads is a RED if it inherits, is OWNED outside,
      or grants an Allow entry outside, SYSTEM, BUILTIN\Administrators, the service account and the
      operator: an outside entry makes the store readable by that principal; an outside owner keeps
      WRITE_DAC and can grant itself access; an inheriting file takes whatever the directory is later
      given. A DACL it cannot read is a CONDITION.

      This replaced a check on the MECHANISM ("the .db still inherits", "the DACL did not change"),
      which encoded the pre-0b rewrite-to-the-opener design and would have flagged Wave 0b's
      same-DACL-for-every-opener as a failure. Note what it cannot see: SQLite deletes -wal and -shm
      on a clean close, and this runs after the service stops, so it measures the .db. A restriction
      warning is still a CONDITION: the open did not do what it tried to.
      -FromServiceLog reads the service's current logs for that warning, and is passed only for the
      service's own opens, so an earlier service warning is never charged to the operator.
    #>
    param([string]$Identity, [string]$Output, [switch]$FromServiceLog)
    $allowed = @("S-1-5-18", "S-1-5-32-544") + @(Get-Sid $ServiceIdentity) + @(
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    foreach ($suffix in "", "-wal", "-shm") {
        $f = "$DbPath$suffix"
        if (-not (Test-Path -LiteralPath $f)) { continue }
        try { $acl = Get-Acl -LiteralPath $f } catch {
            Add-Condition "after $Identity's open, $Operator could not read the DACL of $(Split-Path -Leaf $f), so its confinement is unmeasured"
            continue
        }
        $leaf = Split-Path -Leaf $f
        if (-not $acl.AreAccessRulesProtected) {
            Add-Failure ("after $Identity's open, $leaf still inherits its directory's entries, so a later " +
                "change to the directory would reach the store")
        }
        $ownerSid = "$($acl.Owner)"
        try {
            $ownerSid = ([Security.Principal.NTAccount]$acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
        } catch { }
        if ($allowed -notcontains $ownerSid) {
            Add-Failure ("after $Identity's open, $leaf is owned by $($acl.Owner), outside SYSTEM, " +
                "Administrators, $ServiceIdentity and $Operator; an owner keeps WRITE_DAC over it")
        }
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = "$($rule.IdentityReference)"
            try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
            if ($allowed -notcontains $sid) {
                Add-Failure ("after $Identity's open, $(Split-Path -Leaf $f) grants $($rule.IdentityReference) " +
                    "($($rule.FileSystemRights)), a principal outside SYSTEM, Administrators, " +
                    "$ServiceIdentity and $Operator, so the store is no longer confined")
            }
        }
    }
    $notes = @()
    if ($FromServiceLog) {
        foreach ($m in (Get-LogMatches -Pattern $RestrictFailPattern | Select-Object -First 2)) {
            $notes += "service log: $(Get-Excerpt $m.Line 200)"
        }
    }
    if ($Output -and $Output -match $RestrictFailPattern) { $notes += "CLI: $(Get-Excerpt $Output 200)" }
    if ($notes.Count -gt 0) {
        Add-Condition "$Identity's open reported a failed restriction: $($notes -join '; ')"
    }
}

function Show-LogTail {
    if (-not (Test-Path -LiteralPath $LogDir)) { Write-Host "(no log directory)"; return }
    foreach ($f in (Get-ChildItem -LiteralPath $LogDir -File -Filter "*.log")) {
        Write-Host "===== $($f.Name) (tail) ====="
        Get-Content -LiteralPath $f.FullName -Tail 40 | Out-Host
    }
}

function Move-PhaseLogs([string]$Phase) {
    if (-not (Test-Path -LiteralPath $LogDir)) { return }
    $dest = Join-Path $LogDir $Phase
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Get-ChildItem -LiteralPath $LogDir -File | Move-Item -Destination $dest -Force
}

function Get-ServiceProcess {
    <#
      Every process under the service's root process, as {Name, Account}. A child must be at least as
      new as its parent: a process whose parent id was merely REUSED by the root is not under it.
    #>
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if (-not $svc -or [int]$svc.ProcessId -eq 0) { return @() }
    $all = @(Get-CimInstance Win32_Process)
    $root = $all | Where-Object { [int]$_.ProcessId -eq [int]$svc.ProcessId } | Select-Object -First 1
    if (-not $root) { return @() }
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($root)
    $seen = @{}
    $result = @()
    while ($queue.Count -gt 0) {
        $proc = $queue.Dequeue()
        if ($seen.ContainsKey([int]$proc.ProcessId)) { continue }
        $seen[[int]$proc.ProcessId] = $true
        $account = "unreadable"
        try {
            $o = Invoke-CimMethod -InputObject $proc -MethodName GetOwner
            if ($o.ReturnValue -eq 0) { $account = "$($o.Domain)\$($o.User)" }
        } catch { }
        $result += New-Object PSObject -Property @{ Name = "$($proc.Name)"; Account = $account }
        foreach ($child in ($all | Where-Object {
                    [int]$_.ParentProcessId -eq [int]$proc.ProcessId -and $_.CreationDate -ge $proc.CreationDate })) {
            $queue.Enqueue($child)
        }
    }
    return $result
}

function Update-OwnerSample([string]$When) {
    # Record every sampled process's account. Any account other than the virtual account is a red:
    # the arm would then not be measuring the default virtual account at all.
    foreach ($p in @(Get-ServiceProcess)) {
        if ($p.Account -ne "unreadable" -and $EngineImages -contains $p.Name.ToLowerInvariant()) {
            [void]$PhaseEngineOwners.Add($p.Account)
        }
        $key = "$($p.Name)=$($p.Account)"
        if ($OwnersSeen.ContainsKey($key)) { continue }
        $OwnersSeen[$key] = $true
        Add-Reading "service process $key ($When)"
        if ($p.Account -eq "unreadable") { continue }
        if ($p.Account -ne $ServiceIdentity) {
            Add-Failure ("a process under service '$ServiceName' ($($p.Name)) runs as '$($p.Account)', " +
                "not $ServiceIdentity ($When), so this arm is not measuring the default virtual account")
        }
    }
}

function Test-EngineSampled {
    # True only when an engine process's owner was READ in the current phase. An unreadable owner, or
    # one sampled in an earlier phase, does not verify the engine that is serving now.
    return ($PhaseEngineOwners.Count -gt 0)
}

function Stop-ServiceProcessTree {
    # Bounded fallback for a service that will not stop: end the service process and every engine
    # process naming this store. Stop-Service is not used here because under Windows PowerShell 5.1
    # it waits on a STOP_PENDING service with no time limit.
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    if ($svc -and [int]$svc.ProcessId -ne 0) {
        Stop-Process -Id ([int]$svc.ProcessId) -Force -ErrorAction SilentlyContinue
    }
    foreach ($p in (Get-CimInstance Win32_Process | Where-Object {
                $_.CommandLine -and $_.CommandLine.IndexOf($DbPath, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
                $EngineImages -contains $_.Name.ToLowerInvariant() })) {
        Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue
    }
}

function Stop-TheService {
    <#
      Stop the service and CONFIRM it: the SCM reports Stopped, and no process still names this store
      on its command line (the SCM reports process id 0 once stopped, so it cannot name an orphaned
      engine child). Throws when either fails, because every later phase would race a live engine
      that re-secures the trio each time NSSM restarts it.
    #>
    $global:LASTEXITCODE = $null
    & $Nssm stop $ServiceName | Out-Host
    $deadline = (Get-Date).AddSeconds(60)
    while ($true) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq "Stopped") { break }
        if ((Get-Date) -ge $deadline) {
            Stop-ServiceProcessTree
            $grace = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $grace) {
                $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
                if (-not $svc -or $svc.Status -eq "Stopped") { break }
                Start-Sleep -Milliseconds 500
            }
            if ($svc -and $svc.Status -ne "Stopped") {
                throw "service '$ServiceName' is still '$($svc.Status)' after the stop and a forced end of its processes"
            }
            break
        }
        Start-Sleep -Milliseconds 500
    }
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        $alive = @(Get-CimInstance Win32_Process | Where-Object {
            $_.CommandLine -and $_.CommandLine.IndexOf($DbPath, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
            $EngineImages -contains $_.Name.ToLowerInvariant() })
        if ($alive.Count -eq 0) { return }
        if ((Get-Date) -ge $deadline) {
            throw ("an engine process (pid $($alive[0].ProcessId)) still names $DbPath 30 s after the " +
                "service stopped; the next open would race it")
        }
        Start-Sleep -Milliseconds 500
    }
}

function Get-RegistrationState {
    <#
      "absent", "marked for deletion", "registered" or "unreadable", for the service named exactly
      $ServiceName. A registration Windows has only MARKED for deletion keeps its registry key, with
      DeleteFlag set, until the last handle to it closes, and is not a live service: nothing here
      calls it one. A key whose values cannot be read is "unreadable", never guessed as either.
      The SCM keeps every service it knows under this key, so the key alone answers; the ci.yml
      step that confirms the smoke's uninstall reads the same key.
    #>
    $key = "$ServicesKey\$ServiceName"
    if (-not (Test-Path -LiteralPath $key)) { return "absent" }
    try {
        $flag = (Get-ItemProperty -LiteralPath $key -ErrorAction Stop).DeleteFlag
    } catch {
        return "unreadable"
    }
    if ("$flag" -eq "1") { return "marked for deletion" }
    return "registered"
}

function Get-InstallerDisplayName([string]$InstallerPath) {
    <#
      The display name install-service.ps1 sets on the registration, read from its own
      `Invoke-Nssm set $ServiceName DisplayName "<name>"` line rather than copied here, so the two
      cannot drift. Throws unless exactly one such line with a literal name is found.
    #>
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($InstallerPath, [ref]$null, [ref]$errs)
    if (@($errs).Count) { throw "install-service.ps1 does not parse, so its display name cannot be read: $($errs[0])" }
    $names = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] -and
            $args[0].GetCommandName() -eq 'Invoke-Nssm' }, $true) | ForEach-Object {
        $e = @($_.CommandElements)
        for ($i = 1; $i -lt $e.Count - 1; $i++) {
            if ($e[$i].Extent.Text -eq 'DisplayName' -and
                $e[$i + 1] -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $e[$i + 1].Value
            }
        }
    })
    if ($names.Count -ne 1) {
        throw ("install-service.ps1 sets the display name on $($names.Count) lines this script can " +
            "read, not one, so the display-name check cannot run. Read the installer's DisplayName line.")
    }
    return $names[0]
}

function Get-DisplayNameHolders([string]$DisplayName) {
    <#
      The names of services other than $ServiceName whose display name is $DisplayName. Windows
      requires display names to be unique, so the install would register $ServiceName and then fail
      to set it, whatever -ServiceName is.
    #>
    return @(Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -eq $DisplayName -and $_.Name -ne $ServiceName } |
        ForEach-Object { $_.Name })
}

function Format-RegistrationState([string]$State) {
    # The state as a sentence reads it: "still <this>".
    if ($State -eq "unreadable") { return "present, with a registry key whose values could not be read," }
    return $State
}

function Get-PreflightRefusal {
    <#
      Why this run must not start, or "" when it may (BACKLOG #7216). It is read before anything is
      deleted or written, so a refusal leaves the host as it was. Each text names its cause and its
      remedy. $Registration is Get-RegistrationState's answer, passed in so the order of the checks
      does not depend on reading the SCM. $Folders are the folders besides -DataDir that this run
      or the installer it runs would write into and re-own. $DisplayNameHolders are the other
      services already holding $DisplayName, the display name the installer sets.
    #>
    param([string]$Path, [string[]]$Folders, [string]$Registration, [string]$DisplayName,
        [string[]]$DisplayNameHolders)
    $root = [System.IO.Path]::GetPathRoot($Path)
    if ($root -and $Path.TrimEnd('\', '/') -eq $root.TrimEnd('\', '/')) {
        return ("-DataDir '$Path' is a volume root. This script writes a settings folder beside " +
            "-DataDir, and a volume root has none beside it. Pass a dedicated folder, such as " +
            "C:\ProgramData\MessageFoundry-w0-provision-first.")
    }
    if ($Registration -eq "marked for deletion") {
        return ("a service named '$ServiceName' is marked for deletion and not yet removed, so " +
            "installing that name again would fail. Close whatever still holds it open (a " +
            "services.msc window, for example) or restart the host, then run again; or pass " +
            "another -ServiceName.")
    }
    if ($Registration -eq "unreadable") {
        return ("a registry key for a service named '$ServiceName' exists under $ServicesKey, but " +
            "its values could not be read, so whether it is registered or only marked for " +
            "deletion is unknown. Check it with 'sc.exe query $ServiceName' and remove it if it is " +
            "a leftover; otherwise pass another -ServiceName.")
    }
    if ($Registration -ne "absent") {
        return ("a service named '$ServiceName' is already registered, and this run did not " +
            "install it. This script would reconfigure that service and then uninstall it. If it " +
            "is a leftover of an earlier run, remove it with " +
            "scripts\service\uninstall-service.ps1 -ServiceName '$ServiceName'; otherwise pass " +
            "another -ServiceName.")
    }
    if (Test-Path -LiteralPath $Path) {
        return ("-DataDir '$Path' already exists, and this run did not create it. This script " +
            "deletes no data directory. If it is a leftover of an earlier run, delete it " +
            "yourself; otherwise pass a new -DataDir.")
    }
    $holders = @($DisplayNameHolders | Where-Object { $_ })
    if ($holders.Count -gt 0) {
        return ("the display name '$DisplayName' that install-service.ps1 sets is already held by " +
            "the service(s) $(($holders | ForEach-Object { "'$_'" }) -join ', '). Windows requires " +
            "display names to be unique, so the install would register '$ServiceName' and then " +
            "fail, whatever -ServiceName is. This script cannot run beside that service: if it is " +
            "a leftover, remove it with scripts\service\uninstall-service.ps1 -ServiceName " +
            "'$($holders[0])', then run again.")
    }
    foreach ($folder in $Folders) {
        if (Test-Path -LiteralPath $folder) {
            return ("the folder '$folder' already exists, and this run did not create it. This " +
                "run, or the installer it runs, would write into it and re-own and lock it. If it " +
                "is a leftover of an earlier run, delete it yourself; otherwise pass a new -DataDir " +
                "(or, for the config folder under the temp directory, run another -Order).")
        }
    }
    return ""
}

function New-OwnDirectory([string]$Path) {
    <#
      Create a folder the installer will re-own and lock, and fail if it is already there. Without
      -Force, a folder that appeared after the preflight read it as absent, and is there by the time
      New-Item checks, is refused here rather than adopted (BACKLOG #7216). It narrows the window
      and does not close it: New-Item checks for the folder and then creates it, and the create
      succeeds on a folder made between the two, which is then adopted.
    #>
    try {
        New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
    } catch {
        throw ("the folder '$Path' could not be created as this run's own: it appeared after the " +
            "preflight found it absent, or could not be made ($($_.Exception.Message)). Nothing " +
            "was written into it. Find what made it, delete it if it is a leftover, and run again.")
    }
}

function Wait-RegistrationGone {
    <#
      Poll until the registration is absent, for at most $Seconds. Returns the last state read, so a
      registration still marked for deletion at the deadline is reported as that, not as live.
      sc.exe delete returns before Windows finishes the removal, so one read straight after it
      would red a removal that was only still finishing.
    #>
    param([int]$Seconds = 30)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        $state = Get-RegistrationState
        if ($state -eq "absent" -or (Get-Date) -ge $deadline) { return $state }
        Start-Sleep -Milliseconds 500
    }
}

function Get-NamedSecretsDirectory {
    <#
      The secrets directory install-service.ps1 named to the service, read back from the environment
      list it registered (BACKLOG #8198 item 12), as the ci.yml service smoke reads it back.
      Exactly one entry, naming a folder that is there, or this throws.
    #>
    param([string[]]$List)
    $entries = @($List | Where-Object { $_ -like "MEFOR_SECRETS_DIRECTORY=*" })
    if ($entries.Count -ne 1) {
        throw "the installer named $($entries.Count) secrets directories to the service, not one"
    }
    $dir = $entries[0].Substring("MEFOR_SECRETS_DIRECTORY=".Length)
    if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
        throw "the secrets directory '$dir' the installer named to the service is not there"
    }
    return $dir
}

function Merge-EnvironmentList {
    <#
      $Registered with $Settings merged over it: an entry of $Registered whose name a setting also
      names is dropped, and every other entry is kept, in order, ahead of the settings. Names
      compare without regard to case, as Windows environment names do. The list written is the
      whole list, so writing only this arm's settings, as an `nssm set` of them once did, dropped
      what the installer registered, at least MEFOR_SECRETS_DIRECTORY (BACKLOG #8198 item 12).
    #>
    param([string[]]$Registered, [string[]]$Settings)
    $names = @($Settings | ForEach-Object { ($_ -split '=', 2)[0] })
    $kept = @($Registered | Where-Object { $_ -and ($names -notcontains (($_ -split '=', 2)[0])) })
    return @($kept + @($Settings))
}

function Invoke-UninstallService {
    & (Join-Path $PSScriptRoot "uninstall-service.ps1") -ServiceName $ServiceName -DataDir $DataDir | Out-Host
}

function Remove-RunRegistration {
    <#
      The cleanup's uninstall (BACKLOG #7216). At least this holds: a run that stopped before its
      install removes nothing, because $InstallAttempted is set only just before install-service.ps1
      runs, and a registration found by the preflight or by the re-read just before the install
      refuses the run. It does not prove the registration it removes is the install's own: one made
      by something else after that re-read, or after an install that failed before registering,
      is removed too. After the
      uninstall it waits for the registration to be gone, and reds THIS run when it is not, so a
      removal Windows left pending is not first seen by the next run's preflight.
    #>
    param([bool]$InstallAttempted, [int]$Seconds = 30)
    if (-not $InstallAttempted) { return }
    if ((Get-RegistrationState) -eq "absent") { return }
    $uninstallError = $null
    try {
        Invoke-UninstallService
    } catch {
        $uninstallError = $_.Exception.Message
    }
    # An uninstall that failed and left the service registered will not finish by waiting.
    $left = if ($uninstallError -and (Get-RegistrationState) -eq "registered") { "registered" }
            else { Wait-RegistrationGone -Seconds $Seconds }
    if ($left -ne "absent") {
        $when = if ($uninstallError) { "after the uninstall failed ($uninstallError)" }
                else { "$Seconds s after the uninstall" }
        Add-Failure ("a service named '$ServiceName', which the cleanup uninstalled because this " +
            "run reached its install, is still " +
            "$(Format-RegistrationState $left) $when, so the next run on this host would be " +
            "refused on it. Remove it by hand, or restart the host if it is only marked for deletion.")
    }
}

function Invoke-ChildProcess {
    <#
      Run one child to completion and return its exit code with its stdout and stderr text. The
      child inherits this process's environment, which is how secrets reach it, never argv.

      [Diagnostics.Process]::Start, not Start-Process. Under Windows PowerShell 5.1, which the CI
      steps run, Start-Process -PassThru returns a Process holding no handle to the child, so a
      child that exits before one is opened leaves ExitCode at $null (merge group run 41491909104,
      on a probe that printed "screen passed"). Reading $p.Handle straight after Start-Process only
      narrows that window: with the parent held 300 ms first, 5.1 read $null 20 times in 20.
      Process.Start keeps the handle CreateProcess returned, and it avoids the native stderr merge
      that aborts a 5.1 script under ErrorActionPreference=Stop.

      Start-Process -Wait waited for the whole process tree. This waits for the child, and the reads
      wait for every holder of the inherited pipes to close them. The callers' children leave no
      descendant behind: the probe runs in one process (provision's icacls runs are subprocess.run,
      waited for), and the messagefoundry.exe launcher waits for its Python. Neither wait is
      bounded, as -Wait was not; the step's timeout-minutes bounds a hang. Stdin is closed, so a
      prompt nobody expected reads end-of-file and fails instead of waiting.

      Process.Start resolves a relative path against the process's current directory, which does
      not follow Set-Location, so pass an absolute FilePath. The working directory is made a plain
      file-system path here, and defaults to the current file-system location, as Start-Process's
      did. The pipes are decoded as [Text.Encoding]::Default, which under 5.1 is the ANSI code page a
      Windows Python writes to a pipe, as the Get-Content read of the old output files did.

      An exit code that still cannot be read throws, with the output, so it is never compared as if
      it were one. The pipe reads use GetResult(), a method, because PowerShell turns an exception
      in a property getter such as Task.Result into $null, which would read as empty output. The
      excerpt is cut here rather than by Get-Excerpt, so the function stands alone for its test.
    #>
    param([string]$FilePath, [string]$Arguments, [string]$WorkingDirectory)
    if (-not $WorkingDirectory) { $WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkingDirectory)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::Default
    $psi.StandardErrorEncoding = [Text.Encoding]::Default
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $p.StandardInput.Close()
        # Both pipes drain while the child runs, so neither can fill and stall it.
        $out = $p.StandardOutput.ReadToEndAsync()
        $err = $p.StandardError.ReadToEndAsync()
        $p.WaitForExit()
        $code = $p.ExitCode
        $result = New-Object PSObject -Property @{
            Code = $code; Out = $out.GetAwaiter().GetResult(); Err = $err.GetAwaiter().GetResult()
        }
    } finally { $p.Dispose() }
    if ($null -eq $code) {
        $text = (($result.Out + " " + $result.Err) -replace "\s+", " ").Trim()
        if ($text.Length -gt 300) { $text = $text.Substring(0, 300) + "..." }
        throw "$FilePath exited, but no exit code could be read from it, so its outcome is unknown. Output: $text"
    }
    return $result
}

function ConvertTo-ArgvString {
    <#
      One command line that the Windows argv rules (CommandLineToArgvW and the C runtime, which
      Python and .NET's own parser follow) split back into exactly $Values (BACKLOG #6185). Each
      value is quoted, each quote in it is escaped, and a run of backslashes is doubled where a quote
      follows it, the closing quote included. Wrapping each value in quotes and nothing more let a
      quote, or a trailing backslash such as a folder's 'C:\data\', merge one value with the next.
      It is not a copy of install-service.ps1's ConvertTo-NativeArgument, which escapes for nssm
      under different rules. \z and not $, which .NET also matches before a final newline.
    #>
    param([string[]]$Values)
    $parts = foreach ($v in $Values) {
        $escaped = [regex]::Replace("$v", '(\\*)"', { param($m) ($m.Groups[1].Value * 2) + '\"' })
        $escaped = [regex]::Replace($escaped, '(\\+)\z', { param($m) $m.Groups[1].Value * 2 })
        '"' + $escaped + '"'
    }
    return (@($parts) -join " ")
}

function Invoke-OperatorCli {
    <#
      Run the Python probe as THIS identity, through Invoke-ChildProcess. Secrets reach the child
      through its inherited environment, never argv, and are cleared after.
    #>
    param([string[]]$Arguments, [hashtable]$Secrets)
    foreach ($k in $Secrets.Keys) { Set-Item -Path "Env:$k" -Value $Secrets[$k] }
    try {
        $argv = ConvertTo-ArgvString (@($Probe) + @($Arguments))
        $c = Invoke-ChildProcess -FilePath $Python -Arguments $argv -WorkingDirectory $RepoRoot
    } finally {
        foreach ($k in $Secrets.Keys) { Remove-Item -Path "Env:$k" -ErrorAction SilentlyContinue }
    }
    $text = ($c.Out + "`n" + $c.Err).Trim()
    Write-Host "----- operator CLI ($($Arguments[0])) exit=$($c.Code) -----"
    Write-Host $text
    return New-Object PSObject -Property @{ Code = $c.Code; Text = $text }
}

function Start-TheService([string]$Phase) {
    <#
      Start the service for a named phase. Moves the previous phase's logs aside first, so a log line
      found later belongs to this phase, and resets the per-phase engine sample. A non-zero `nssm
      start` is recorded, not failed: an engine that dies early on an unreadable store can make NSSM
      report the start as failed, and that is the very case the phase's own proof must attribute.
    #>
    $script:CurrentPhase = "service $Phase"
    $PhaseEngineOwners.Clear()
    Move-PhaseLogs ("before-" + ($Phase -replace "[^A-Za-z0-9]+", "-"))
    $global:LASTEXITCODE = $null
    & $Nssm start $ServiceName | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Add-Reading "nssm start for $Phase exited '$LASTEXITCODE'; the phase's own proof decides the verdict"
    }
}

function Test-GateRefusalLine([string]$Line, [string]$Clause = $GateRefusal) {
    <#
      Whether one log line is the ADR 0167 REFUSAL: it carries the gate's clause ($Clause, or a
      narrower one such as $NoAdminRefusal) and the refusal's own words. The skipped-gate warning and
      the warn-mode line carry the clause alone, and an engine that logs either goes on to start and
      serve, so neither may count as a refusal.
    #>
    return ($Line -match [regex]::Escape($Clause)) -and ($Line -match [regex]::Escape($StartRefused))
}

function Wait-ForGateRefusal([string]$Phase) {
    <#
      Wait until the service logs the ADR 0167 refusal (Test-GateRefusalLine), which it reaches only
      after opening the store and reading its users. Samples process owners throughout, since NSSM
      restarts the refused engine and each restart is a new process. Returns $true on the refusal,
      $false on timeout, and $false at once, with a reading quoting it, when one of the gate's
      let-it-start lines ($GateLetStart) is logged. Any other line is waited past.
    #>
    # Read by callers after a $false, so a failure text does not name a lockout when the gate logged
    # a let-start line. Not every gate outcome is recognised. At least the Vault-transit
    # integrity-seal refusal ("refusing to start a PHI instance: the accounts could not be checked
    # against their integrity seal ...") carries $StartRefused but not $GateRefusal, and contains no
    # $GateLetStart prefix. On such a path the wait times out, and the caller prints its timeout text and the store-access
    # attribution (Get-Attribution) rather than naming the gate.
    $script:GateLetStartSeen = $false
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        Update-OwnerSample "during $Phase"
        $gate = @(Get-LogMatches ([regex]::Escape($GateRefusal)))
        if (@($gate | Where-Object { Test-GateRefusalLine $_.Line }).Count -gt 0) { return $true }
        # Only the gate's own let-it-start lines end the wait: other engine lines carry the clause
        # too, and say nothing about this gate. Searched on their own, since the could-not-run
        # warning does not carry the clause.
        $letStart = @(Get-LogMatches $GateLetStart)
        if ($letStart.Count -gt 0) {
            Add-Reading ("during $Phase the service reached the ADR 0167 gate, which did not refuse " +
                "the start: $(Get-Excerpt $letStart[0].Line 300)")
            $script:GateLetStartSeen = $true
            return $false
        }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Add-FirstStartFailure {
    <#
      The failure for a first start on a fresh store that Wait-ForGateRefusal did not see refused.
      As in the control and restart branches, it gives the store-access attribution unless the wait
      saw one of the gate's let-start lines ($GateLetStart).
    #>
    $what = if ($script:GateLetStartSeen) { "logged a line of the ADR 0167 gate letting the start go on (the READING line quotes it), where a refusal was expected," }
            elseif (Test-Path -LiteralPath $DbPath) { "created $DbPath but did not log the expected refusal line" }
            else { "never created $DbPath" }
    $cause = if ($script:GateLetStartSeen) { "No store-access attribution is given for a start the gate let go on." }
             else { Get-Attribution $ServiceIdentity (Get-ServiceSids) "" }
    Add-Failure ("$ServiceIdentity $what within $WaitSeconds s on a fresh store. " + $cause)
    Show-LogTail
}

function Test-ServiceServes([string]$Phase, [string]$StoreOrigin) {
    <#
      The engine is up on this store and a session can be had: /health over https pinned to the
      engine's own certificate, then sign-in as the provisioned administrator. The engine process
      itself must be among the sampled processes, so the identity check cannot pass on nssm.exe alone.
    #>
    $h = Invoke-OperatorCli -Arguments @("health", $BaseUrl, $CertPath, "$WaitSeconds") -Secrets @{}
    for ($i = 0; $i -lt 3; $i++) { Update-OwnerSample "during $Phase"; Start-Sleep -Seconds 1 }
    if ($h.Code -eq 4) {
        # The probe's own exit for a reply longer than it reads: something answered, so this is
        # neither a timeout nor a store-access reading.
        Add-Failure ("/health on $BaseUrl answered with a reply longer than the probe reads ($Phase), " +
            "which is not the engine's answer; no store-access attribution is given for it. " +
            "Output: $(Get-Excerpt $h.Text)")
        Show-LogTail
        return
    }
    if ($h.Code -ne 0) {
        Add-Failure ("$ServiceIdentity did not answer /health within $WaitSeconds s on $DbPath, which " +
            "$StoreOrigin ($Phase). " + (Get-Attribution $ServiceIdentity (Get-ServiceSids) $h.Text))
        Show-LogTail
        return
    }
    if (-not (Test-EngineSampled)) {
        Add-Failure ("the engine answered /health but no engine process ($($EngineImages -join ', ')) " +
            "was found under service '$ServiceName' ($Phase), so its run-as account is unverified")
    }
    $l = Invoke-OperatorCli -Arguments @("login", $BaseUrl, $CertPath, $Username) `
        -Secrets @{ MEFOR_W0_ADMIN_PASSWORD = $Password }
    if ($l.Code -ne 0) {
        Add-Failure ("$ServiceIdentity served /health on $DbPath ($Phase), but signing in as " +
            "'$Username' did not yield a session. Output: $(Get-Excerpt $l.Text)")
        return
    }
    Add-Reading "$ServiceIdentity opened $DbPath, which $StoreOrigin, and sign-in as '$Username' yielded a session ($Phase)"
}

# --- setup ------------------------------------------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "measure-store-access.ps1 installs a service and must run elevated."
}
if (-not $AppExe) { $AppExe = (Get-Command messagefoundry).Source }
# $AppExe stays as passed for gen-key and the installer. protect-key gets the file Start-Process ran:
# a bare name from PATH, never $PWD (measured on 5.1 and 7.6, as & does for gen-key), and a path
# against $PWD. Process.Start would search the process's own and current directories first.
$AppExeFile = if ($AppExe -match '[\\/]') { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AppExe) }
              else { (Get-Command $AppExe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source }
$Python = (Get-Command python).Source
$Nssm = Join-Path $NssmDir "nssm.exe"
$TempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$Work = Join-Path $TempRoot "w0-store-access-$Order"
# One per order, as the installer re-owns and locks it: a folder an earlier arm left is refused below.
$ConfigDir = Join-Path $TempRoot "w0-store-access-config-$Order"
$Probe = Join-Path $Work "probe.py"

# Before anything below deletes or writes (BACKLOG #7216). The secrets folder is
# install-service.ps1's default for a run that names none, as this one does.
# The display name is read from the installer itself. A preflight that cannot run is a refusal too.
$preflight = try {
    $InstallerDisplayName = Get-InstallerDisplayName "$PSScriptRoot\install-service.ps1"
    Get-PreflightRefusal -Path $DataDir -Registration (Get-RegistrationState) `
        -Folders @($SettingsDir, "$($DataDir.TrimEnd('\'))-secrets", $ConfigDir) `
        -DisplayName $InstallerDisplayName -DisplayNameHolders (Get-DisplayNameHolders $InstallerDisplayName)
} catch {
    "the preflight could not run, so nothing was checked: $($_.Exception.Message)"
}
if ($preflight) {
    # Reported the way every other red is: an ::error annotation, a RED line, then the throw.
    Add-Failure "measure-store-access.ps1 refused to run and changed nothing: $preflight"
    Write-Host "RED: $($Failures[0])"
    throw "RED [$Order]: 1 failure(s); the first: $($Failures[0])"
}
# Set just before install-service.ps1 runs. The cleanup uninstalls nothing while it is false.
$InstallAttempted = $false

Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $Work | Out-Null
New-OwnDirectory $ConfigDir

# The smallest graph `serve` accepts: one loopback MLLP inbound whose router selects nothing. The
# measurement is store access, so no connector the store question does not need is wired.
$ConfigModule = @'
from messagefoundry import MLLP, inbound, router

inbound("IB_W0_STORE_ACCESS", MLLP(port=__MLLP_PORT__), router="w0_store_access_router")


@router("w0_store_access_router")
def route(msg):
    return []
'@
Set-Content -LiteralPath (Join-Path $ConfigDir "IB_W0_STORE_ACCESS.py") -Encoding Ascii `
    -Value ($ConfigModule -replace "__MLLP_PORT__", "$MllpPort")

# The probe. `provision` replaces ONLY _read_new_password, then runs the real CLI entry point, so
# settings, the at-rest gate, open_store(create=True) and provision_first_administrator are the
# shipped code path. `health` and `login` speak https pinned to the engine's own minted certificate.
# `screen` runs provision-admin's password policy on a candidate and exits 3 on a refusal, which
# New-SyntheticPassword reads as "draw again"; keep 3 for that meaning alone. `health` and `login`
# exit 4 on a reply longer than the probe reads, which is its own failure and not "unreachable".
# They use no proxy and follow no redirect (BACKLOG #6186).
$ProbeSource = @'
import http.client
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request


def _provision(argv):
    import messagefoundry.__main__ as cli

    password = os.environ.pop("MEFOR_W0_ADMIN_PASSWORD")

    def _read_new_password(prompt):
        return password

    cli._read_new_password = _read_new_password
    return cli.main(["provision-admin", *argv])


def _screen(username, db):
    # The screen provision-admin runs before it creates the store: the same settings load (the working
    # directory's messagefoundry.toml, the MEFOR_* environment, the --db override) and the same
    # PasswordPolicy call. Prints only the refused clauses, never the password. Exit 3 is a refusal.
    from messagefoundry.auth.policy import PasswordPolicy
    from messagefoundry.config.settings import load_settings

    password = os.environ.pop("MEFOR_W0_ADMIN_PASSWORD")
    settings = load_settings(cli={"store": {"path": db}})
    problems = PasswordPolicy.from_settings(settings.auth).violations(password, username=username)
    if problems:
        print("screen refused the candidate: " + "; ".join(problems))
        return 3
    print("screen passed")
    return 0


# The most of one reply the probe reads. /health and the sign-in answer in far less; a longer reply
# is not the engine's answer, and is refused as that rather than read without end (BACKLOG #6186).
_MAX_REPLY = 64 * 1024


class _ReplyTooLarge(Exception):
    # Not an OSError, so _health reports it as itself and never as "unreachable".
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect comes back as its own status and is never followed, for every request: a
    # followed redirect would copy the Authorization header, with the session token, to the new
    # URL. The probe talks to the loopback engine alone (BACKLOG #6186).
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read(resp):
    chunks = []
    size = 0
    while True:
        chunk = resp.read(_MAX_REPLY + 1 - size)
        if not chunk:
            # A bounded read() ends quietly on a body cut short of its Content-Length, where an
            # unbounded one raised, so the shortfall is checked here.
            short = getattr(resp, "length", None)
            if isinstance(short, int) and short > 0:
                raise ConnectionError(f"the reply ended {short} bytes short of its Content-Length")
            return b"".join(chunks).decode("utf-8", "replace")
        chunks.append(chunk)
        size += len(chunk)
        if size > _MAX_REPLY:
            raise _ReplyTooLarge(f"the reply ran past {_MAX_REPLY} bytes")


def _call(method, url, cafile, body=None, token=None):
    ctx = ssl.create_default_context(cafile=cafile)
    # The empty ProxyHandler stands in for the default one, which would take a proxy from the
    # environment or the registry (BACKLOG #6186).
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx), _NoRedirect()
    )
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, _read(resp)
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, _read(exc)


def _health(base, cafile, seconds):
    # Retries inside one process until the deadline; the certificate is minted during startup, so
    # early misses are ordinary. Prints the last outcome only. An oversized reply is not a miss:
    # it stops at once with exit 4.
    deadline = time.monotonic() + float(seconds)
    last = "never tried"
    while time.monotonic() < deadline:
        try:
            status, _ = _call("GET", base + "/health", cafile)
        except _ReplyTooLarge as exc:
            print(f"health reply refused: {exc}, which is not the engine's answer")
            return 4
        except (OSError, ssl.SSLError) as exc:
            last = f"unreachable: {exc}"
        except http.client.HTTPException as exc:
            last = f"a malformed or cut-short reply: {exc!r}"
        else:
            if status == 200:
                print("health status=200")
                return 0
            last = f"status={status}"
        time.sleep(2)
    print(f"health never answered 200 in {seconds} s; last: {last}")
    return 1


def _login(base, cafile, username):
    try:
        return _login_once(base, cafile, username)
    except _ReplyTooLarge as exc:
        print(f"login reply refused: {exc}, which is not the engine's answer")
        return 4
    except (OSError, ssl.SSLError, ValueError, http.client.HTTPException) as exc:
        print(f"login failed: {exc!r}")
        return 1


def _login_once(base, cafile, username):
    password = os.environ.pop("MEFOR_W0_ADMIN_PASSWORD")
    status, text = _call(
        "POST", base + "/auth/login", cafile, {"username": username, "password": password}
    )
    print(f"login status={status}")
    if status != 200:
        print(f"login body={text[:300]}")
        return 1
    token = json.loads(text).get("token") or ""
    if not token:
        print("login answered 200 with no session token")
        return 1
    status, text = _call("GET", base + "/auth/me", cafile, token=token)
    print(f"me status={status}")
    return 0 if status == 200 else 1


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "screen":
        sys.exit(_screen(sys.argv[2], sys.argv[3]))
    if mode == "provision":
        sys.exit(_provision(sys.argv[2:]))
    if mode == "health":
        sys.exit(_health(sys.argv[2], sys.argv[3], sys.argv[4]))
    if mode == "login":
        sys.exit(_login(sys.argv[2], sys.argv[3], sys.argv[4]))
    sys.exit("unknown mode " + mode)
'@
Set-Content -LiteralPath $Probe -Value $ProbeSource -Encoding Ascii

$StoreKey = (& $AppExe gen-key).Trim()
if (-not $StoreKey) { throw "messagefoundry gen-key produced no store key" }
if ($env:GITHUB_ACTIONS -eq "true") {
    # Synthetic and per run. Masked anyway, so no later echo can print it in clear. New-SyntheticPassword
    # masks each password candidate the same way before anything can echo it.
    Write-Host "::add-mask::$StoreKey"
}
$BaseUrl = "https://127.0.0.1:$Port"

Write-Host "===== ADR 0183 Wave 0: $Order, operator=$Operator, service=$ServiceIdentity ====="
Write-Host "store: $DbPath"

try {
    # Drawn inside the try, so a broken screen reds through Add-Failure and the cleanup below like any
    # other step. $ProvisionEnvironment is the one environment both the screen and every
    # provision-admin call below run under, so both load the same settings. The password itself rides
    # MEFOR_W0_ADMIN_PASSWORD, added per call.
    $ProvisionEnvironment = @{
        MEFOR_STORE_ENCRYPTION_KEY = $StoreKey
        # Not a secret; it rides the same inherited-environment channel so it is cleared after.
        MEFOR_SECURITY_REQUIRE_MFA = "false"
    }
    $CurrentPhase = "operator password screen"
    $Password = New-SyntheticPassword -ForUsername $Username -ForDbPath $DbPath `
        -Environment $ProvisionEnvironment
    $CurrentPhase = "setup"

    # --- install under the DEFAULT virtual account (no -ServiceAccount, no -AllowLocalSystem) ------
    # The service refuses to start with no --service-config (vault BACKLOG #2626 step 2). This arm
    # sets everything through the environment, so the file holds only a comment. It sits in a folder
    # of its own beside the data directory, which -LockConfigDir locks.
    $ServiceConfig = Join-Path $SettingsDir "messagefoundry.toml"
    New-OwnDirectory $SettingsDir
    [System.IO.File]::WriteAllText($ServiceConfig, "# ADR 0183 store-access arm: set through the service's environment.`n")
    # The installer refuses an editable or user-writable engine install (vault BACKLOG #2626), and
    # the launcher on PATH is the checkout's editable one. So the service runs the installer's
    # default root, which the CI job builds from the wheel first, unless -AppExe names another.
    # -ProjectRoot keeps the value file this checkout's environments\prod.toml, as it was when the
    # service ran from the checkout.
    $installArgs = @{}
    if ($PSBoundParameters.ContainsKey('AppExe')) { $installArgs['AppExe'] = $AppExe }
    # Read again: install-service.ps1 takes an existing registration as a rerun, so one made since
    # the preflight would be reconfigured here and uninstalled by the cleanup (BACKLOG #7216).
    $late = Get-RegistrationState
    if ($late -ne "absent") {
        throw ("a service named '$ServiceName' is $(Format-RegistrationState $late) now, and was " +
            "absent when this run started, so this run did not register it and will not install " +
            "over it. Find what registered it, and run again once it is gone.")
    }
    # The installer creates -DataDir with -Force and re-owns it, so it would adopt one that appeared
    # since the preflight. Creating it here, without -Force, refuses one that is already there by
    # now (BACKLOG #7216). It narrows the window and does not close it: New-OwnDirectory says why.
    # Nothing before this writes it.
    New-OwnDirectory $DataDir
    $InstallAttempted = $true
    & (Join-Path $PSScriptRoot "install-service.ps1") -ServiceName $ServiceName @installArgs `
        -NssmDir $NssmDir -Config $ConfigDir -ServiceConfig $ServiceConfig -ProjectRoot $RepoRoot `
        -DataDir $DataDir -Port $Port -LogLevel INFO -Environment prod -LockConfigDir
    $startName = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").StartName
    Add-Reading "SCM run-as account for '$ServiceName' is '$startName'"
    # The engine's store rule reads the data directory's OWNER as well as its DACL, so record it.
    Add-Reading "data directory owner is '$((Get-Acl -LiteralPath $DataDir).Owner)'"
    if ($startName -ne $ServiceIdentity) {
        throw ("the service is configured to run as '$startName', not $ServiceIdentity; this arm " +
            "would not measure the default virtual account, so it measures nothing")
    }
    # Vault BACKLOG #2595: the service refuses a store key in its NSSM environment, which any local
    # user can read. So the key reaches it the way the service smoke passes its own: a DPAPI key
    # file that only the service's virtual account and administrators can read, which
    # docs/SERVICE.md lists first. protect-key makes it from the key in this process's environment,
    # cleared after. Through Invoke-ChildProcess, for the reasons it gives.
    $StoreKeyFile = Join-Path $DataDir "store.key.dpapi"
    $env:MEFOR_STORE_ENCRYPTION_KEY = $StoreKey
    try {
        $protect = (Invoke-ChildProcess -FilePath $AppExeFile -Arguments (ConvertTo-ArgvString @(
            "protect-key", "--out", $StoreKeyFile, "--grant-account", $ServiceIdentity)))
    } finally {
        Remove-Item Env:MEFOR_STORE_ENCRYPTION_KEY -ErrorAction SilentlyContinue
    }
    # The key comes from the environment, not --generate, so protect-key's stderr carries no key.
    if ($protect.Code -ne 0 -or -not (Test-Path -LiteralPath $StoreKeyFile)) {
        throw ("protect-key could not write the store key file $StoreKeyFile (exit $($protect.Code)): " +
            (Get-Excerpt $protect.Err))
    }
    # BACKLOG #1966 (R4 (a), ADR 0200): an enforcing PHI start needs verified-TLS forwarding to a
    # non-loopback collector. The gate reads configuration only, so `siem.invalid` never resolving is
    # fine. The CA+CRL goes in the data directory, whose inherited ACL lets the service account read it.
    $syslogCa = (& python (Join-Path $PSScriptRoot "..\ci\make_syslog_ca_crl.py") (Join-Path $DataDir "syslog-ca")).Trim()
    if (-not (Test-Path -LiteralPath $syslogCa)) { throw "make_syslog_ca_crl.py produced no CA+CRL bundle" }
    # The service's environment list is written whole, so the list written is the installer's, read
    # back here, with this arm's settings merged over it (BACKLOG #8198 item 12). The secrets
    # directory it names is checked first, so a list that names none, or a folder that is not there,
    # stops here. It is written to the Parameters key as a multi-string, as install-service.ps1's
    # Set-ServiceEnvironmentValue writes it, so no entry passes through a native command line.
    $parametersKey = "$ServicesKey\$ServiceName\Parameters"
    $registered = (Get-ItemProperty -LiteralPath $parametersKey -Name AppEnvironmentExtra).AppEnvironmentExtra
    [void](Get-NamedSecretsDirectory -List @($registered))
    $serviceEnvironment = Merge-EnvironmentList -Registered @($registered) -Settings @(
        "MEFOR_STORE_ENCRYPTION_KEY_FILE=$StoreKeyFile",
        "MEFOR_ALERTS_EMAIL_SMTP_HOST=127.0.0.1",
        "MEFOR_ALERTS_EMAIL_SMTP_PORT=2525",
        "MEFOR_ALERTS_EMAIL_FROM=mefor-w0@example.invalid",
        "MEFOR_ALERTS_EMAIL_TO=mefor-w0@example.invalid",
        "MEFOR_SECURITY_DELETE_MESSAGE_BODIES_AFTER_DAYS=30",
        "MEFOR_RETENTION_DEAD_LETTER_DAYS=30",
        "MEFOR_RETENTION_SEARCH_PRESET_DAYS=30",
        "MEFOR_SECURITY_ALLOW_KEEPING_TRANSFORM_STATE_INDEFINITELY=true",
        "MEFOR_LOGGING_FORWARD_HOST=siem.invalid",
        "MEFOR_EGRESS_ALLOWED_SYSLOG=siem.invalid",
        "MEFOR_LOGGING_FORWARD_PROTOCOL=tls",
        "MEFOR_LOGGING_FORWARD_TLS_CA_FILE=$syslogCa",
        "MEFOR_LOGGING_FORWARD_TLS_CRL_FILE=$syslogCa",
        "MEFOR_SECURITY_BLOCK_UNLISTED_OUTBOUND=true",
        "MEFOR_SECURITY_REQUIRE_MFA=false")
    Set-ItemProperty -LiteralPath $parametersKey -Name AppEnvironmentExtra -Type MultiString `
        -Value ([string[]]$serviceEnvironment)
    $stored = @((Get-ItemProperty -LiteralPath $parametersKey -Name AppEnvironmentExtra).AppEnvironmentExtra)
    if (($stored -join "`n") -cne (@($serviceEnvironment) -join "`n")) {
        throw "the service's environment list read back differs from the list written"
    }

    # ADR 0197 Amendment A: under [security].require_mfa, provision-admin enrols an authenticator app
    # at an interactive console, which this unattended smoke does not have, and the product offers no
    # non-interactive TOTP input on purpose. So the smoke runs with require_mfa OFF, on the operator
    # CLI and on the service alike (above), and passes --no-totp, which provision-admin allows only
    # in that posture. The bind is loopback, so the single-factor refusal for an exposed PHI bind does
    # not apply. What this arm measures is store access, which the factor does not touch.
    $provisionArgs = @(
        "provision", "--username", $Username, "--email", $Email, "--db", $DbPath, "--json", "--no-totp"
    )
    # The screen above ran under $ProvisionEnvironment, so provision-admin loads the same settings.
    $cliSecrets = $ProvisionEnvironment.Clone()
    $cliSecrets["MEFOR_W0_ADMIN_PASSWORD"] = $Password

    if ($Order -eq "ProvisionFirst") {
        # 1. The operator provisions the fresh store.
        $CurrentPhase = "operator provision"
        $r = Invoke-OperatorCli -Arguments $provisionArgs -Secrets $cliSecrets
        Show-Trio "operator provisioned"
        if ($r.Code -ne 0) {
            Add-Failure ("$Operator could not provision the fresh store $DbPath through provision-admin " +
                "(exit $($r.Code)). " + (Get-Attribution $Operator (Get-OperatorSids) $r.Text))
        } else {
            Test-Resecured -Identity $Operator -Output $r.Text
            # 2 and 3. The service starts on the store the operator created and secured, and serves.
            Start-TheService "start"
            $failed = $Failures.Count
            Test-ServiceServes "the start" "$Operator provisioned"
            Stop-TheService
            Show-Trio "service started"
            if ($Failures.Count -eq $failed) {
                Test-Resecured -Identity $ServiceIdentity -FromServiceLog
            }
        }
    } elseif ($Order -eq "StartFirstEndToEnd") {
        # 1. The service starts first on a fresh store. No account exists, so the ADR 0167 gate must
        #    refuse for want of an Administrator, and name provision-admin.
        Start-TheService "first start"
        $opened = Wait-ForGateRefusal "the first start"
        Stop-TheService
        Show-Trio "service first start"
        $credentialFile = Join-Path $DataDir "bootstrap-admin.txt"
        if (Test-Path -LiteralPath $credentialFile) {
            Add-Failure ("$ServiceIdentity wrote $credentialFile on its first start; since ADR 0183 " +
                "Wave 2 no path writes a bootstrap credential file (AC-13)")
        }
        $noAdmin = @(Get-LogMatches ([regex]::Escape($NoAdminRefusal)) |
            Where-Object { Test-GateRefusalLine $_.Line $NoAdminRefusal })
        if (-not $opened) {
            Add-FirstStartFailure
        } elseif ($noAdmin.Count -eq 0) {
            $line = @(Get-LogMatches ([regex]::Escape($GateRefusal)) |
                Where-Object { Test-GateRefusalLine $_.Line } | Select-Object -First 1 |
                ForEach-Object { Get-Excerpt $_.Line 300 })
            Add-Failure ("$ServiceIdentity was refused by the ADR 0167 gate on a fresh store, but not " +
                "in the words '$NoAdminRefusal'. A refusal for a missing address would mean the first " +
                "start created an account no operator named; the refusal line says which. " +
                "Refusal line: $($line -join ' ')")
            Show-LogTail
        } elseif (@($noAdmin | Where-Object { $_.Line -match [regex]::Escape($ProvisionHint) }).Count -eq 0) {
            Add-Failure ("$ServiceIdentity was refused for want of an Administrator, but the refusal " +
                "does not name '$ProvisionHint', so it does not lead to the fix (AC-11). Gate line: " +
                "$(Get-Excerpt $noAdmin[0].Line 300)")
            Show-LogTail
        } else {
            Add-Reading "$ServiceIdentity created and opened $DbPath, then the ADR 0167 gate refused it for want of an Administrator and named provision-admin (expected)"
            Test-Resecured -Identity $ServiceIdentity -FromServiceLog
            # 2. The operator provisions the store the service created and was refused on.
            $CurrentPhase = "operator provision"
            $r = Invoke-OperatorCli -Arguments $provisionArgs -Secrets $cliSecrets
            Show-Trio "operator provisioned"
            if ($r.Code -ne 0) {
                $why = if ($r.Text -match [regex]::Escape($ProvisionDecline)) {
                    "provision-admin found an enabled Administrator already in a store no operator had provisioned, so a start created one. "
                } else { "" }
                Add-Failure ("$Operator could not provision $DbPath, which $ServiceIdentity created and " +
                    "was refused on (exit $($r.Code)). " + $why +
                    (Get-Attribution $Operator (Get-OperatorSids) $r.Text))
            } else {
                Add-Reading "$Operator provisioned '$Username' into $DbPath after the refused start"
                Test-Resecured -Identity $Operator -Output $r.Text
                # 3. The service starts again on the store the operator provisioned, and serves.
                Start-TheService "restart"
                $failed = $Failures.Count
                Test-ServiceServes "the restart" "$ServiceIdentity created and $Operator provisioned"
                Stop-TheService
                Show-Trio "service restart"
                if ($Failures.Count -eq $failed) {
                    Test-Resecured -Identity $ServiceIdentity -FromServiceLog
                }
            }
        }
    } else {
        # 1. The service starts first on a fresh store and is refused by the ADR 0167 gate.
        Start-TheService "first start"
        $opened = Wait-ForGateRefusal "the first start"
        Stop-TheService
        Show-Trio "service first start"
        if (-not $opened) {
            Add-FirstStartFailure
        } else {
            Add-Reading "$ServiceIdentity created and opened $DbPath, then the ADR 0167 gate refused it (expected)"
            Test-Resecured -Identity $ServiceIdentity -FromServiceLog
            # 2. The operator opens that store through the CLI's path.
            $CurrentPhase = "operator open"
            $r = Invoke-OperatorCli -Arguments $provisionArgs -Secrets $cliSecrets
            Show-Trio "operator open"
            $provisioned = ($r.Code -eq 0)
            $declined = ($r.Text -match [regex]::Escape($ProvisionDecline))
            if (-not ($provisioned -or $declined)) {
                Add-Failure ("$Operator ran provision-admin on $DbPath, which $ServiceIdentity created, " +
                    "and it exited $($r.Code) without provisioning or declining, so the operator's " +
                    "open is unproven. " +
                    (Get-Attribution $Operator (Get-OperatorSids) $r.Text))
                # CONTROL: restart the service on the store it created and report whether it logs the
                # refusal again. The trio listing above shows what the operator's failed run left.
                Start-TheService "reopen of its own store (control)"
                $own = Wait-ForGateRefusal "the control reopen"
                Stop-TheService
                if ($own) {
                    Add-Reading "control: $ServiceIdentity, restarted on the store it created, logged the expected refusal, so it reopened that store"
                } elseif ($script:GateLetStartSeen) {
                    Add-Failure ("control: $ServiceIdentity, restarted on the store it created, logged a " +
                        "line of the ADR 0167 gate letting the start go on (the reading above), where " +
                        "this control expected a refusal. No store-access attribution is given for it.")
                    Show-LogTail
                } else {
                    Add-Failure ("control: $ServiceIdentity, restarted on the store it created itself, " +
                        "did not log the expected refusal line in $WaitSeconds s. " +
                        (Get-Attribution $ServiceIdentity (Get-ServiceSids) ""))
                    Show-LogTail
                }
            } else {
                $how = if ($provisioned) { "and provisioned it (no account existed, as since ADR 0183 Wave 2)" }
                       else { "and provision-admin declined on an existing Administrator (the pre-Wave 2 bootstrap shape)" }
                Add-Reading "$Operator opened $DbPath $how"
                Test-Resecured -Identity $Operator -Output $r.Text
                # 3. The service starts again on the store after the operator's open.
                Start-TheService "restart"
                if ($provisioned) {
                    # An addressed Administrator now exists, so the gate passes: prove the open by serving.
                    $failed = $Failures.Count
                    Test-ServiceServes "the restart" "$Operator provisioned"
                    Stop-TheService
                    if ($Failures.Count -eq $failed) {
                        Test-Resecured -Identity $ServiceIdentity -FromServiceLog
                    }
                } else {
                    $reopened = Wait-ForGateRefusal "the restart"
                    Stop-TheService
                    if (-not $reopened -and $script:GateLetStartSeen) {
                        Add-Failure ("$ServiceIdentity, restarted on $DbPath after $Operator's open, " +
                            "logged a line of the ADR 0167 gate letting the start go on (the reading " +
                            "above), where the restart expected a refusal. No store-access attribution " +
                            "is given for it.")
                        Show-LogTail
                    } elseif (-not $reopened) {
                        Add-Failure ("$ServiceIdentity, restarted on $DbPath after $Operator's open, " +
                            "did not log the expected refusal line in $WaitSeconds s. " +
                            (Get-Attribution $ServiceIdentity (Get-ServiceSids) ""))
                        Show-LogTail
                    } else {
                        Add-Reading "$ServiceIdentity reopened $DbPath after $Operator's open"
                        Test-Resecured -Identity $ServiceIdentity -FromServiceLog
                    }
                }
                Show-Trio "service restart"
            }
        }
    }
} catch {
    # Name the phase in flight and read the trio from that phase's identity, so an aborted arm still
    # says whose step it was.
    $who = if ($CurrentPhase -like "operator*") { $Operator } else { $ServiceIdentity }
    $sids = if ($CurrentPhase -like "operator*") { Get-OperatorSids } else { Get-ServiceSids }
    $detail = if (Test-Path -LiteralPath $DbPath) { " Trio: $((Get-TrioReport -Identity $who -IdentitySids $sids).Text)" } else { "" }
    Add-Failure ("the $Order arm stopped during '$CurrentPhase' ($who) before its measurement " +
        "finished: $($_.Exception.Message).$detail")
    Show-LogTail
} finally {
    try {
        Remove-RunRegistration -InstallAttempted $InstallAttempted
    } catch {
        Add-Failure ("the cleanup could not confirm that the service '$ServiceName' this run " +
            "installed is gone, so the next run on this host may be refused on it: " +
            "$($_.Exception.Message)")
    }
    Remove-Item -LiteralPath $Probe -Force -ErrorAction SilentlyContinue
}

Write-Host "===== ADR 0183 Wave 0 summary: $Order ====="
foreach ($r in $Readings) { Write-Host "READING: $r" }
foreach ($c in $Conditions) { Write-Host "CONDITION: $c" }
if ($Failures.Count -gt 0) {
    foreach ($f in $Failures) { Write-Host "RED: $f" }
    throw "RED [$Order]: $($Failures.Count) failure(s); the first: $($Failures[0])"
}
if ($Conditions.Count -gt 0) {
    $why = "both identities opened the store, but at least one open reported a failed restriction or an unreadable DACL: $($Conditions -join ' / ')"
    Write-Host "::warning title=ADR 0183 Wave 0 ($Order) GREEN (CONDITIONAL)::$(Format-Annotation $why)"
    Write-Host "GREEN (CONDITIONAL) [$Order]: $why"
} else {
    Write-Host "GREEN [$Order]: both identities opened the store in this order, and no confinement check went red."
}
# The Actions wrapper exits with $LASTEXITCODE, which the last native command (nssm, icacls) set.
exit 0
