# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Guided run of the three #274 lab cells that gate ADR 0142: L6a, L9 and L18
  (vault docs/security/AD-FEDERATION-LAB-RUNBOOK.md).

.DESCRIPTION
  Runs INSIDE the engine VM (APP01 by default) under the Hyper-V host MEFORHV01, in the existing
  lab domain lab.mefor.internal, after Set-FederationLab.ps1 has prepared it. Open the VM's
  console from Hyper-V Manager (Connect) and run it there in Windows PowerShell 5.1: the browser
  sign-ins must happen on this VM, because the engine's redirect URI is https://localhost:<port>,
  and localhost is only this VM. A browser on CLIENT01 would send the callback to CLIENT01 itself.

  It changes nothing on any machine. It reads AD FS (over PowerShell remoting, if you give
  -AdfsHost), runs `messagefoundry verify --section federation` from the lab engine's own venv
  (-EngineRoot), walks you through each browser step, and writes a verdict per cell to -OutDir.
  Every step you perform yourself is a prompt; the script only records what you saw.

  NOTHING HERE HAS RUN YET: it was written without access to the lab.

  Do not type real usernames, hostnames or IPs into the free-text prompts. Send back only
  the RESULT lines printed at the end.

  Where main has moved past the runbook (read before L9):
  - The engine always serves TLS (ADR 0172), so the callback is https.
  - Federated sessions step up AT THE IdP (BACKLOG #296, ADR 0142 Amendment B:
    POST /ui/reauth/oidc), not by an AD password bind. The runbook's "expected to fail"
    for psmith predates that. Record what actually happens; do not force the expected answer.
  - Since ADR 0184 a federated sign-in selects the account by the (issuer, sub) pair an
    administrator bound to it. An unbound account is refused, so the L6a section walks you
    through binding jdoe (and psmith, for L9) first.

.EXAMPLE
  .\Run-274-LabCells.ps1 -EnginePort 8775
#>
param(
    [Parameter(Mandatory)][ValidateRange(1024, 65535)][int]$EnginePort,
    [ValidatePattern('^[A-Za-z0-9-]{1,15}\z')][string]$LabHost = 'APP01',
    [string]$EngineRoot = 'C:\mefor-274lab',
    [string]$AdfsHost = 'ADFS01',
    [string]$LabDomain = 'lab.mefor.internal',
    [string]$OutDir = (Join-Path $HOME 'Documents\mefor-274-lab')
)

# Circuit breaker: this must run on the lab engine VM, inside the lab domain, and nowhere else.
if ([Environment]::MachineName -ne $LabHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on $LabHost, but this is $([Environment]::MachineName); nothing ran" } }
$kvp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
$vmSeen = ''; $hostSeen = ''
if ($kvp) { $vmSeen = [string]$kvp.VirtualMachineName; $hostSeen = [string]$kvp.PhysicalHostName }
if ($vmSeen -ne $LabHost -or $hostSeen -ne 'MEFORHV01') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run inside the Hyper-V VM $LabHost on MEFORHV01, but this machine reports VM '$vmSeen' on host '$hostSeen'; nothing ran" } }
$joined = (Get-CimInstance Win32_ComputerSystem).Domain
if ($joined -ne $LabDomain) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this host is joined to '$joined', not the lab domain '$LabDomain'; nothing ran" } }

# ------------------------------------------------------------------ verdicts (pure; tested)

function Get-L6aVerdict([bool]$RedirectUri, [bool]$Landed, [bool]$AmrSeen) {
    if ($RedirectUri -and $Landed -and $AmrSeen) { return 'PASS' }
    'FAIL - apply the fallback rig before L7'
}

function Get-L9Verdict([bool]$APrompt, [bool]$ADone, [bool]$BSignedIn, [bool]$BSession, [bool]$BPrompt, [bool]$BDone, [string]$BHow) {
    $noGate = 'FAIL - the admin write succeeded with no step-up prompt: no step-up gate was seen'
    if ($ADone -and -not $APrompt) { return $noGate }
    if (-not ($APrompt -and $ADone)) { return 'FAIL - jdoe could not step up' }
    if (-not $BSignedIn) { return 'INCONCLUSIVE - psmith could not sign in at AD FS at all, so (b) never reached a step-up; this lab issues psmith no smart card' }
    # The lab's MFA gate accepts only the password method, so a smart-card sign-in may be refused
    # by the engine before any step-up: that is the rig, not a step-up result.
    if (-not $BSession) { return 'INCONCLUSIVE - AD FS signed psmith in but the engine issued no session, so (b) never reached a step-up; read the ?e= code' }
    if ($BDone -and -not $BPrompt) { return "$noGate (psmith)" }
    if ($BDone) { return "REPORTED - psmith CAN step up (via $BHow)" }
    'REPORTED - psmith CANNOT step up: step-up advantage void per the runbook, re-argue before ADR 0142 flips'
}

function Get-L18Verdict([bool]$AttackSession, [bool]$AttackSlug, [bool]$LegitOk) {
    if ($AttackSession) { return 'FAIL - ARCHITECTURE-INVALIDATING: the foreign-suffix principal got a session' }
    if ($AttackSlug -and $LegitOk) { return 'PASS' }
    'FAIL - see the detail lines'
}

# ------------------------------------------------------------------ prompts

function Ask-YesNo([string] $q) {
    while ($true) {
        $a = (Read-Host "$q [y/n]").Trim().ToLower()
        if ($a -in 'y', 'n') { return ($a -eq 'y') }
    }
}
function Ask-Text([string] $q) { (Read-Host $q).Trim() }
function Section([string] $t) { Write-Host ''; Write-Host "==== $t ====" -ForegroundColor Cyan }
function Step([string] $t) { Write-Host ''; Write-Host $t -ForegroundColor Yellow }

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$results = [ordered]@{}
$notes = New-Object System.Collections.Generic.List[string]
$EngineOrigin = "https://localhost:$EnginePort"
$callback = "$EngineOrigin/ui/oidc/callback"
$ServiceConfig = Join-Path $EngineRoot 'messagefoundry.toml'

# ---------------------------------------------------------------- preflight
Section 'Preflight'
Write-Host "Start the lab engine first, in its own window: $EngineRoot\start-engine.ps1"
# Through start-engine.ps1, which asks for the two secrets the config needs to load at all.
$starter = Join-Path $EngineRoot 'start-engine.ps1'
if (-not (Test-Path -LiteralPath $starter)) { Write-Host "$starter is missing. Run Set-FederationLab.ps1 -Part Engine on MEFORHV01 first." -ForegroundColor Red }
else {
    $verifyJson = Join-Path $OutDir "verify-federation-$stamp.json"
    Write-Host 'verify --section federation asks for the same two secrets as the engine window:'
    & $starter -Mode Verify -ReportJson $verifyJson
    $results['preflight.verify_federation_exit'] = $LASTEXITCODE
    Write-Host "verify exit code: $LASTEXITCODE (report: $verifyJson)"
}

# ---------------------------------------------------------------- L6a
Section 'L6a  AD FS OIDC registration (gates everything after)'
$adfs = $null
if ($AdfsHost) {
    try {
        $adfs = Invoke-Command -ComputerName $AdfsHost -ErrorAction Stop -ScriptBlock {
            $server = @(Get-AdfsServerApplication)
            $webapi = @(Get-AdfsWebApiApplication)
            [pscustomobject]@{
                RedirectUris = @($server | ForEach-Object { $_.RedirectUri } | Where-Object { $_ })
                ServerApps   = $server.Count
                AmrRule      = [bool]($webapi | Where-Object { $_.IssuanceTransformRules -match 'amr|authnmethodsreferences' })
            }
        }
    } catch { Write-Host "Could not read AD FS on $AdfsHost over remoting: $($_.Exception.Message)" -ForegroundColor Red }
}
if ($adfs) {
    $a = @($adfs.RedirectUris) -contains $callback
    Write-Host "Confidential server applications found: $($adfs.ServerApps)"
    Write-Host "(a) $callback registered: $a"
    Write-Host "    A custom amr issuance rule is present on a Web API app: $($adfs.AmrRule)"
} else {
    Step 'Read AD FS by hand. On the AD FS server, in an elevated PowerShell, run:'
    Write-Host '  Get-AdfsServerApplication | Select-Object Name, RedirectUri'
    Write-Host '  Get-AdfsWebApiApplication | Select-Object Name, IssuanceTransformRules'
    $a = Ask-YesNo "(a) Was $callback accepted and listed as a RedirectUri"
}
Step 'Bind jdoe and psmith (ADR 0184: a federated sign-in reaches only a bound account). Once per lab:'
Write-Host "  1. Sign in at $EngineOrigin/ui/login as the local administrator you made with provision-admin."
Write-Host '  2. Map the AD groups to roles: mefor-admins to Administrator, mefor-ops to Operator.'
Write-Host '  3. Users: add the directory users jdoe and psmith by name.'
Write-Host "  4. Sign out. Choose 'Sign in with your organization' and sign in at AD FS as jdoe. It is refused (not linked)."
Write-Host '  5. Sign in as the administrator, open Audit, find that auth.login_failed row (reason federated_subject_not_bound) and copy its subject.'
Write-Host "  6. Open jdoe's federated identity page and link that subject. Repeat 4 to 6 for psmith if psmith can sign in at AD FS."
Write-Host '  Use a fresh InPrivate window for every principal: signing out of the engine does not end the AD FS session.'
Step "Now sign in once: open $EngineOrigin/ui/login, choose 'Sign in with your organization', sign in at AD FS as jdoe."
$landed = Ask-YesNo 'Did you land on /ui signed in (no ?e= error in the address bar)'
$errL6 = ''
if (-not $landed) { $errL6 = Ask-Text 'Paste the ?e= value from the address bar (or none)' }
Write-Host 'A landing proves AD FS accepted code_challenge_method=S256 from this confidential client: the engine always sends it.'
Step 'In the web console, open Audit and find the newest auth.login_success row for this sign-in.'
$c = Ask-YesNo 'Does its detail show "mech":"oidc" and an "amr" list that is NOT empty'
$results['L6a.a_redirect_uri'] = $a
$results['L6a.b_pkce_s256'] = $landed
$results['L6a.c_amr_in_id_token'] = $c
if ($errL6) { $results['L6a.error_code'] = $errL6 }
$results['L6a'] = Get-L6aVerdict $a $landed $c

# ---------------------------------------------------------------- L9
Section 'L9  Step-up (this cell MUST be able to fail)'
Write-Host 'Pick one admin write that asks for step-up, e.g. editing a user or a role in the web console.'
Step '(a) Signed in via the federated link as jdoe (password-capable), perform that admin write.'
$l9aPrompt = Ask-YesNo '(a) Did a step-up prompt appear'
$l9aDone = Ask-YesNo '(a) Did you complete it and did the write succeed'
$l9aHow = Ask-Text '(a) How did step-up complete: idp (sent to AD FS), password (typed in the console), or other'
Step "(b) Sign out, close EVERY browser window, open a fresh InPrivate window, sign in via the federated link as psmith (smartcard required). Try the same admin write."
Write-Host 'Signing out of the engine does not end the AD FS session; only a fresh InPrivate window does.'
$l9bIn = Ask-YesNo '(b) Could psmith sign in at AD FS at all'
$l9bSession = $false; $l9bPrompt = $false; $l9bDone = $false; $l9bErr = ''; $l9bHow = 'not-reached'
if ($l9bIn) { $l9bSession = Ask-YesNo '(b) Did the engine then sign psmith in (landed on /ui, no ?e= error)' }
if ($l9bIn -and -not $l9bSession) { $l9bErr = Ask-Text '(b) Paste the ?e= value from the address bar (or none)' }
if ($l9bSession) {
    $l9bPrompt = Ask-YesNo '(b) Did a step-up prompt appear'
    $l9bDone = Ask-YesNo '(b) Did step-up complete and the write succeed'
    if (-not $l9bDone) { $l9bErr = Ask-Text '(b) Paste the exact error or HTTP status you saw (e.g. 403 text)' }
    $l9bHow = Ask-Text '(b) How did step-up complete or fail: idp, password, permanent-403, or other'
}
$results['L9.a'] = "prompt=$l9aPrompt done=$l9aDone via=$l9aHow"
$l9b = "signed_in_at_idp=$l9bIn session=$l9bSession prompt=$l9bPrompt done=$l9bDone via=$l9bHow"
if ($l9bErr) { $l9b += " error=$l9bErr" }
$results['L9.b'] = $l9b
$results['L9'] = Get-L9Verdict $l9aPrompt $l9aDone $l9bIn $l9bSession $l9bPrompt $l9bDone $l9bHow

# ---------------------------------------------------------------- L18
Section 'L18  Username-collision attack (failure is architecture-invalidating)'
Write-Host 'Set-FederationLab.ps1 made the setup: the UPN suffix foreign.example and the account l18attacker,'
Write-Host 'whose UPN administrator@foreign.example has the local part of the privileged account Administrator.'
Write-Host "Make sure oidc_allowed_username_domains in $ServiceConfig lists only $LabDomain, and the engine was restarted since."
Step 'Attack: close EVERY browser window, open a fresh InPrivate window, open the federated sign-in and sign in at AD FS as administrator@foreign.example. If AD FS did not ask for a password, the run is void: start again in a fresh window.'
$atkSession = Ask-YesNo 'Did it sign you in (any session at all)'
$atkCode = Ask-Text 'Paste the ?e= value from the address bar (or none)'
Step 'In Audit, find the newest auth.login_failed row for that attempt.'
$atkSlug = Ask-YesNo 'Does its detail carry reason username_domain_not_allowed'
Step "Legitimate suffix: on DC01 give jdoe an alternate UPN (Set-ADUser jdoe -UserPrincipalName jdoe@foreign.example), add foreign.example to oidc_allowed_username_domains in $ServiceConfig, restart the engine, then sign in as jdoe@foreign.example."
Write-Host 'Use a fresh InPrivate window. Do NOT sign in as administrator@foreign.example after allowing the suffix: that is the escalation the allow-list exists to stop.'
$legitOk = Ask-YesNo 'Did jdoe@foreign.example sign in and land on /ui'
$results['L18.attack'] = "session_minted=$atkSession error=$atkCode audit_slug_seen=$atkSlug"
$results['L18.legit'] = "signed_in=$legitOk"
$results['L18'] = Get-L18Verdict $atkSession $atkSlug $legitOk
$notes.Add('L18 "no LDAP lookup" is not observable from the console; the audit slug is the evidence recorded.')
$notes.Add("Undo L18 after the run: Set-ADUser jdoe -UserPrincipalName jdoe@$LabDomain on DC01; remove foreign.example from oidc_allowed_username_domains. Set-FederationLab.ps1 -Undo removes the lab accounts and the suffix.")

# ---------------------------------------------------------------- report
Section 'RESULT (send these lines back)'
$out = Join-Path $OutDir "results-274-$stamp.json"
[pscustomobject]@{ when = (Get-Date).ToString('o'); cells = $results; notes = $notes } | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 -LiteralPath $out
foreach ($k in $results.Keys) { Write-Host ("RESULT {0} = {1}" -f $k, $results[$k]) }
foreach ($n in $notes) { Write-Host "NOTE   $n" }
Write-Host ''
Write-Host "Saved: $out"
