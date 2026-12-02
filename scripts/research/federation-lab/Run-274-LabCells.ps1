# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Guided run of the three #274 lab cells that gate ADR 0142: L6a, L9 and L18
  (vault docs/security/AD-FEDERATION-LAB-RUNBOOK.md), on the federation lab engine VM.

.DESCRIPTION
  Runs on the engine VM (APP01 by default) in the existing lab domain lab.mefor.internal, after
  Setup-274Lab.ps1 -Action Apply, with the lab engine running in another window
  (Start-274LabEngine.ps1). The browser runs on this VM too, because the redirect URI is
  https://localhost:<EnginePort>/ui/oidc/callback.

  It changes nothing on any machine, except that its optional directory-rows step creates the
  engine's own account rows (POST /users/directory) in the lab store. It asks you to run
  `messagefoundry verify --section federation` (Start-274LabEngine.ps1 -Command Verify), walks you through each browser
  step, records what you saw, and writes a verdict per cell to -OutDir. Every step you perform is a
  prompt; the script only records the answer.

  Do not type real usernames, hostnames or IPs into the free-text prompts. Send back only the
  RESULT lines printed at the end.

  Where main has moved past the runbook:
  - The engine always serves TLS (ADR 0172), so the callback is https.
  - A federated sign-in selects its account by the verified (issuer, sub) pair an administrator
    bound to it (ADR 0184). A first sign-in is refused as not linked until the administrator makes
    the directory row and links the sub; section B below does that first.
  - Federated sessions step up AT THE IdP (BACKLOG #296, ADR 0142 Amendment B: POST
    /ui/reauth/oidc), not by an AD password bind. The runbook's "expected to fail" for psmith
    predates that. L9 records what actually happens; it expects no 403.
  - The lab engine takes no MFA claim from the token ([auth].oidc_require_mfa_claim = false: the
    lab farm asserts none), and [auth].require_mfa stays on, so each federated account enrols an
    engine authenticator with a one-time enrolment code the administrator issues.

  CIRCUIT BREAKERS (CLAUDE.md section 5): the computer name must be -LabHost, the Hyper-V
  data-exchange values must name -LabVM on -HyperVHost, and the machine must be joined to
  -LabDomain.

.EXAMPLE
  .\Run-274-LabCells.ps1 -LabHost APP01 -EnginePort 18443
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string] $LabHost,
    [Parameter(Mandatory)][ValidateRange(1024, 65535)][int] $EnginePort,
    [ValidatePattern('^([A-Za-z0-9][A-Za-z0-9-]{0,14})?\z')][string] $LabVM = '',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string] $HyperVHost = 'MEFORHV01',
    [ValidatePattern('^[A-Za-z]:\\[A-Za-z0-9._\\-]+\z')][string] $EngineRoot = 'C:\mefor-274lab',
    [string] $LabDomain = 'lab.mefor.internal',
    [string] $OutDir = (Join-Path $HOME 'Documents\mefor-274-lab')
)

# Circuit breaker: this must run on the lab engine VM, inside the lab domain, and nowhere else.
if ([Environment]::MachineName -ne $LabHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on $LabHost, but this is $([Environment]::MachineName); nothing ran" } }
if (-not $LabVM) { $LabVM = $LabHost }
$kvp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
$vmSeen = ''; $hostSeen = ''
if ($kvp) { $vmSeen = [string]$kvp.VirtualMachineName; $hostSeen = [string]$kvp.PhysicalHostName }
if ($vmSeen -ne $LabVM -or $hostSeen -ne $HyperVHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run inside the Hyper-V VM $LabVM on $HyperVHost, but this machine reports VM '$vmSeen' on host '$hostSeen'; nothing ran" } }
$joined = [string](Get-CimInstance Win32_ComputerSystem).Domain
if ($joined -ne $LabDomain) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this host is joined to '$joined', not the lab domain '$LabDomain'; nothing ran" } }

# --- verdicts (pure; tests lift these by the PowerShell AST and run them as written) ------------

function Get-L6aVerdict([bool]$RedirectUri, [bool]$Landed, [bool]$AmrNonEmpty) {
    if ($RedirectUri -and $Landed -and $AmrNonEmpty) { 'PASS' } else { 'FAIL - apply the fallback rig before L7' }
}

# The fixed answers to L9 (b)'s "how" prompt. No free text reaches the verdict.
$L9HowChoices = @('idp', 'code', 'password', 'other', 'no-sign-in')

function Get-L9Verdict([bool]$APrompt, [bool]$ADone, [bool]$BLanded, [bool]$BPrompt, [bool]$BDone, [string]$BHow) {
    # BLanded is section B's answer: psmith linked and landed on /ui. BHow is one of $L9HowChoices.
    if ($BHow -notin $L9HowChoices) { throw "L9 (b) answer '$BHow' is not one of: $($L9HowChoices -join ', ')" }
    if ($ADone -and -not $APrompt) { 'FAIL - jdoe''s admin write went through with no step-up prompt' }
    elseif (-not ($APrompt -and $ADone)) { 'FAIL - jdoe could not step up' }
    elseif ($BDone -and -not $BPrompt) { 'FAIL - psmith''s admin write went through with no step-up prompt' }
    elseif ($BHow -eq 'no-sign-in') {
        if ($BDone) { 'INCONCLUSIVE - L9 (b) records no psmith sign-in, yet the write succeeded; run L9 (b) again' }
        elseif ($BLanded) { 'INCONCLUSIVE - psmith landed in section B but L9 (b) records no sign-in; run L9 (b) again' }
        else { 'REPORTED - psmith never signed in at the IdP, so its step-up was not observed' }
    }
    elseif (-not $BLanded) { 'INCONCLUSIVE - psmith did not land in section B, yet L9 (b) records a sign-in; run section B and L9 (b) again' }
    elseif ($BDone) { "REPORTED - psmith CAN step up (via $BHow)" }
    else { 'REPORTED - psmith CANNOT step up: step-up advantage void per the runbook, re-argue before ADR 0142 flips' }
}

function Get-L18Verdict([bool]$AttackSession, [bool]$AttackSlug, [bool]$LegitOk) {
    if ($AttackSession) { 'FAIL - ARCHITECTURE-INVALIDATING: the foreign-suffix principal got a session' }
    elseif ($AttackSlug -and $LegitOk) { 'PASS' }
    else { 'FAIL - see the detail lines' }
}

function Ask-YesNo([string] $q) {
    while ($true) {
        $a = (Read-Host "$q [y/n]").Trim().ToLower()
        if ($a -in 'y', 'n') { return ($a -eq 'y') }
    }
}
function Ask-Choice([string] $q, [string[]] $choices) {
    # Asks until the answer is one of the fixed choices, so no free text decides a verdict.
    while ($true) {
        $a = (Read-Host "$q [$($choices -join '/')]").Trim().ToLower()
        if ($a -in $choices) { return $a }
    }
}
function Ask-Text([string] $q) { (Read-Host $q).Trim() }
function Section([string] $t) { Write-Host ''; Write-Host "==== $t ====" -ForegroundColor Cyan }
function Step([string] $t) { Write-Host ''; Write-Host $t -ForegroundColor Yellow }

function Invoke-Cells {
    $ErrorActionPreference = 'Continue'
    $py = Join-Path $EngineRoot 'venv\Scripts\python.exe'
    $api = Join-Path $EngineRoot 'lab\lab274_api.py'
    $ca = Join-Path $EngineRoot 'api-generated-cert.pem'
    $base = "https://127.0.0.1:$EnginePort"
    $origin = "https://localhost:$EnginePort"
    $callback = "$origin/ui/oidc/callback"
    if (-not (Test-Path -LiteralPath (Join-Path $EngineRoot 'mefor-274lab.created'))) { throw "STOP     $EngineRoot holds no lab install from Setup-274Lab.ps1; nothing ran" }
    if (-not (Test-Path -LiteralPath $py)) { throw "STOP     no lab venv at $py; nothing ran" }
    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $results = [ordered]@{}
    $notes = New-Object System.Collections.Generic.List[string]

    # ------------------------------------------------------------ preflight
    Section 'Preflight'
    if (-not (Test-Path -LiteralPath $ca)) { Write-Host "No engine certificate at $ca yet: start the engine once (Start-274LabEngine.ps1), then run this again." -ForegroundColor Red; return }
    & $py -I $api --base $base --ca $ca health
    $results['preflight.health_exit'] = $LASTEXITCODE
    if ($LASTEXITCODE -ne 0) { Write-Host 'The lab engine does not answer. Start it in another window (README step 5).' -ForegroundColor Red }
    Step "In a third window run: Start-274LabEngine.ps1 -LabHost $LabHost -EnginePort $EnginePort -Command Verify (it asks for the two secrets, and writes its report under $EngineRoot)."
    # Reported by you, not measured here: the verify runs in another window.
    $results['preflight.verify_federation_exit_as_reported'] = Ask-Text 'Its exit code, as it printed it (or skipped)'

    # ------------------------------------------------------------ B: binding, before any cell
    Section 'B  Administrator, role map and bindings (ADR 0184), before any cell'
    Write-Host "Browse on THIS VM to $origin/ui. The engine's certificate is its self-signed placeholder for 127.0.0.1, so the browser warns once; continue to localhost."
    Step '1. Sign in as the lab administrator you made with Start-274LabEngine.ps1 -Command ProvisionAdmin (password and authenticator code).'
    Step "2. AD groups ($origin/ui/ad-groups): map mefor-admins to administrator and mefor-ops to operator."
    if (Ask-YesNo '3. Create the directory rows for jdoe, asmith and psmith now (POST /users/directory; asks for the administrator password and code)') {
        # Never empty: Windows PowerShell 5.1 drops an empty native argument, and argparse would then
        # take the first test user as the administrator.
        $admin = ''
        while (-not $admin) { $admin = Ask-Text 'Lab administrator username' }
        & $py -I $api --base $base --ca $ca directory-rows --admin $admin jdoe asmith psmith
        $results['B.directory_rows_exit'] = $LASTEXITCODE
    }
    Step "4. For jdoe, then psmith: in a private window, open $origin/ui/login, choose the federated sign-in, sign in at AD FS. It is refused as not linked."
    Write-Host "   As the administrator, open Audit ($origin/ui/audit), find the newest auth.login_failed row with reason federated_subject_not_bound,"
    Write-Host '   copy its "subject", then Users > that account > Federated identity > Link, and paste it. Then issue that account an enrolment code (Users > account).'
    Write-Host '   Sign in again as that account: it asks for the enrolment code, then an authenticator enrolment, then lands on /ui.'
    $bJdoe = Ask-YesNo 'Is jdoe linked and able to land on /ui'
    $bPsmith = Ask-YesNo 'Is psmith linked and able to land on /ui'
    $bPsmithStop = ''
    if (-not $bPsmith) { $bPsmithStop = Ask-Text 'psmith: where did it stop (e.g. AD FS refused the sign-in: no smartcard)' }
    $results['B.jdoe_bound_and_landed'] = $bJdoe
    $results['B.psmith_bound_and_landed'] = $bPsmith
    if ($bPsmithStop) { $results['B.psmith_stopped_at'] = $bPsmithStop }

    # ------------------------------------------------------------ L6a
    Section 'L6a  AD FS OIDC registration (gates everything after)'
    Step "(a) On MEFORHV01, Setup-274Lab.ps1 -Action Plan -EnginePort $EnginePort lists the AD FS application group's redirect URIs (its Plan refuses, since the lab is installed; the facts above the refusals are what you read)."
    $a = Ask-YesNo "(a) Did it list $callback"
    Step "(b) Sign in once: open $origin/ui/login, choose the federated sign-in, sign in at AD FS as jdoe."
    $landed = Ask-YesNo 'Did you land on /ui signed in (no ?e= error in the address bar)'
    $errL6 = ''
    if (-not $landed) { $errL6 = Ask-Text 'Paste the ?e= value from the address bar (or none)' }
    Write-Host 'A landing proves AD FS accepted code_challenge_method=S256 from this confidential client: the engine always sends it.'
    Step '(c) In the web console, open Audit and find the newest auth.login_success row for this sign-in.'
    $c = Ask-YesNo '(c) Does its detail show "mech":"oidc" and an "amr" list that is NOT empty'
    $amrSeen = Ask-Text '(c) The amr values shown, as URIs or names (they are AD FS method names, not personal data), or none'
    $results['L6a.a_redirect_uri'] = $a
    $results['L6a.b_pkce_s256'] = $landed
    $results['L6a.c_amr_in_id_token'] = $c
    $results['L6a.c_amr_values'] = $amrSeen
    if ($errL6) { $results['L6a.error_code'] = $errL6 }
    $results['L6a'] = Get-L6aVerdict $a $landed $c

    # ------------------------------------------------------------ L9
    Section 'L9  Step-up (this cell MUST be able to fail; it records, it expects no 403)'
    Write-Host 'Pick one admin write that asks for step-up, e.g. Users > asmith > change the display name.'
    Step '(a) Signed in via the federated link as jdoe (password-capable), perform that admin write.'
    $l9aPrompt = Ask-YesNo '(a) Did a step-up prompt appear'
    $l9aDone = Ask-YesNo '(a) Did you complete it and did the write succeed'
    $l9aHow = Ask-Text '(a) How did step-up complete: idp (sent to AD FS), code (engine authenticator), password, or other'
    Step '(b) Sign out. Sign in via the federated link as psmith (smartcard required). Try the same admin write.'
    $l9bPrompt = Ask-YesNo '(b) Did a step-up prompt appear'
    $l9bDone = Ask-YesNo '(b) Did step-up complete and the write succeed'
    $l9bErr = ''
    if (-not $l9bDone) { $l9bErr = Ask-Text '(b) Paste the exact error, ?e= value or HTTP status you saw' }
    $l9bHow = Ask-Choice '(b) How did step-up complete or fail (no-sign-in: psmith never got in)' $L9HowChoices
    $results['L9.a'] = "prompt=$l9aPrompt done=$l9aDone via=$l9aHow"
    $results['L9.b'] = "landed_in_B=$bPsmith prompt=$l9bPrompt done=$l9bDone via=$l9bHow" + $(if ($l9bErr) { " error=$l9bErr" } else { '' })
    $results['L9'] = Get-L9Verdict $l9aPrompt $l9aDone $bPsmith $l9bPrompt $l9bDone $l9bHow

    # ------------------------------------------------------------ L18
    Section 'L18  Username-collision attack (failure is architecture-invalidating)'
    Write-Host "Setup-274Lab.ps1 -Action Apply made l18attacker with UPN administrator@foreign.example, and the engine allows only $LabDomain."
    Step 'Attack: in a private window, open the federated sign-in and sign in at AD FS as administrator@foreign.example.'
    $atkSession = Ask-YesNo 'Did it sign you in (any session at all)'
    $atkCode = Ask-Text 'Paste the ?e= value from the address bar (or none)'
    Step 'In Audit, find the newest auth.login_failed row for that attempt.'
    $atkSlug = Ask-YesNo 'Does its detail carry reason username_domain_not_allowed'
    Step 'Legitimate suffix:'
    Write-Host '  1. On MEFORHV01: Setup-274Lab.ps1 -Action L18LegitOn (jdoe''s UPN becomes jdoe@foreign.example).'
    Write-Host "  2. Here: stop the engine (Ctrl+C), then start it with Start-274LabEngine.ps1 -LabHost $LabHost -EnginePort $EnginePort -AlsoAllowUsernameDomain foreign.example"
    Write-Host '  3. Sign in via the federated link as jdoe@foreign.example.'
    Write-Host '  Do NOT sign in as administrator@foreign.example while the suffix is allowed: that is the escalation the allow-list exists to stop.'
    $legitOk = Ask-YesNo 'Did jdoe@foreign.example sign in and land on /ui'
    Write-Host '  Then: MEFORHV01 Setup-274Lab.ps1 -Action L18LegitOff, and restart the engine without -AlsoAllowUsernameDomain.'
    $results['L18.attack'] = "session_minted=$atkSession error=$atkCode audit_slug_seen=$atkSlug"
    $results['L18.legit'] = "signed_in=$legitOk"
    $results['L18'] = Get-L18Verdict $atkSession $atkSlug $legitOk
    $notes.Add('L18 "no LDAP lookup" is not observable from the console; the audit slug is the evidence recorded.')

    # ------------------------------------------------------------ report
    Section 'RESULT (send these lines back)'
    $out = Join-Path $OutDir "results-274-$stamp.json"
    [pscustomobject]@{ when = (Get-Date).ToString('o'); cells = $results; notes = $notes } | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 -LiteralPath $out
    foreach ($k in $results.Keys) { Write-Host ('RESULT {0} = {1}' -f $k, $results[$k]) }
    foreach ($n in $notes) { Write-Host "NOTE   $n" }
    Write-Host ''
    Write-Host "Saved: $out"
}

Invoke-Cells
