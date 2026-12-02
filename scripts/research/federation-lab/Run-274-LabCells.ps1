# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Guided run of the three #274 lab cells that gate ADR 0142: L6a, L9 and L18
  (vault docs/security/AD-FEDERATION-LAB-RUNBOOK.md).

.DESCRIPTION
  Runs on Box B, the domain-joined lab engine host, in the throwaway mefor.lab forest.
  It changes nothing on any machine. It reads AD FS (over PowerShell remoting, if you give
  -AdfsHost), runs `messagefoundry verify --section federation`, walks you through each
  browser step, and writes a verdict per cell to -OutDir. Every step you perform yourself
  is a prompt; the script only records what you saw.

  Do not type real usernames, hostnames or IPs into the free-text prompts. Send back only
  the RESULT lines printed at the end.

  Two places where main has moved past the runbook (read before L9):
  - The engine always serves TLS now (ADR 0172), so the callback is https unless
    [api].tls_terminated_upstream is set. -EngineOrigin defaults to https.
  - Federated sessions now step up AT THE IdP (BACKLOG #296, ADR 0142 Amendment B:
    POST /ui/reauth/oidc), not by an AD password bind. The runbook's "expected to fail"
    for psmith predates that. Record what actually happens; do not force the expected answer.

.EXAMPLE
  .\Run-274-LabCells.ps1 -LabHost ENGINEB -ConfigDir C:\mefor\config -AdfsHost DCA
#>
param(
    [Parameter(Mandatory)] [string] $LabHost,
    [Parameter(Mandatory)] [string] $ConfigDir,
    [string] $AdfsHost = '',
    [string] $EngineOrigin = 'https://localhost:8765',
    [string] $LabDomain = 'mefor.lab',
    [string] $ServiceConfig = '',
    [string] $OutDir = (Join-Path $HOME 'Documents\mefor-274-lab')
)

# Circuit breaker: this must run on the lab engine host, inside the lab forest, and nowhere else.
if ([Environment]::MachineName -ne $LabHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on $LabHost, but this is $([Environment]::MachineName); nothing ran" } }
$joined = (Get-CimInstance Win32_ComputerSystem).Domain
if ($joined -ne $LabDomain) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this host is joined to '$joined', not the lab forest '$LabDomain'; nothing ran" } }

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$results = [ordered]@{}
$notes = [System.Collections.Generic.List[string]]::new()
$callback = "$($EngineOrigin.TrimEnd('/'))/ui/oidc/callback"

function Ask-YesNo([string] $q) {
    while ($true) {
        $a = (Read-Host "$q [y/n]").Trim().ToLower()
        if ($a -in 'y', 'n') { $a -eq 'y'; break }
    }
}
function Ask-Text([string] $q) { (Read-Host $q).Trim() }
function Section([string] $t) { Write-Host ''; Write-Host "==== $t ====" -ForegroundColor Cyan }
function Step([string] $t) { Write-Host ''; Write-Host $t -ForegroundColor Yellow }

# ---------------------------------------------------------------- preflight
Section 'Preflight'
$mf = Get-Command messagefoundry -ErrorAction SilentlyContinue
if (-not $mf) { Write-Host 'messagefoundry is not on PATH. Activate the engine venv, then run this again.' -ForegroundColor Red }
else {
    $verifyJson = Join-Path $OutDir "verify-federation-$stamp.json"
    $vargs = @('verify', '--section', 'federation', '--config', $ConfigDir, '--report-json', $verifyJson)
    if ($ServiceConfig) { $vargs += @('--service-config', $ServiceConfig) }
    & messagefoundry @vargs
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
    $a = $adfs.RedirectUris -contains $callback
    Write-Host "Confidential server applications found: $($adfs.ServerApps)"
    Write-Host "(a) $callback registered: $a"
    Write-Host "    A custom amr issuance rule is present on a Web API app: $($adfs.AmrRule)"
} else {
    Step "Read AD FS by hand. On the AD FS server, in an elevated PowerShell, run:"
    Write-Host "  Get-AdfsServerApplication | Select-Object Name, RedirectUri"
    Write-Host "  Get-AdfsWebApiApplication | Select-Object Name, IssuanceTransformRules"
    $a = Ask-YesNo "(a) Was $callback accepted and listed as a RedirectUri"
}
Step "Now sign in once: open $EngineOrigin/ui/login, choose 'Sign in with your organization', sign in at AD FS as jdoe."
$landed = Ask-YesNo 'Did you land on /ui signed in (no ?e= error in the address bar)'
$errL6 = if (-not $landed) { Ask-Text 'Paste the ?e= value from the address bar (or none)' } else { '' }
Write-Host 'A landing proves AD FS accepted code_challenge_method=S256 from this confidential client: the engine always sends it.'
$b = $landed
Step 'In the web console, open Audit and find the newest auth.login_success row for this sign-in.'
$c = Ask-YesNo 'Does its detail show "mech":"oidc" and an "amr" list that is NOT empty'
$results['L6a.a_redirect_uri'] = $a
$results['L6a.b_pkce_s256'] = $b
$results['L6a.c_amr_in_id_token'] = $c
if ($errL6) { $results['L6a.error_code'] = $errL6 }
$results['L6a'] = if ($a -and $b -and $c) { 'PASS' } else { 'FAIL - apply the fallback rig before L7' }

# ---------------------------------------------------------------- L9
Section 'L9  Step-up (this cell MUST be able to fail)'
Write-Host 'Pick one admin write that asks for step-up, e.g. editing a user or a role in the web console.'
Step '(a) Signed in via the federated link as jdoe (password-capable), perform that admin write.'
$l9aPrompt = Ask-YesNo '(a) Did a step-up prompt appear'
$l9aDone = Ask-YesNo '(a) Did you complete it and did the write succeed'
$l9aHow = Ask-Text '(a) How did step-up complete: idp (sent to AD FS), password (typed in the console), or other'
Step '(b) Sign out. Sign in via the federated link as psmith (smartcard / passwordless). Try the same admin write.'
$l9bPrompt = Ask-YesNo '(b) Did a step-up prompt appear'
$l9bDone = Ask-YesNo '(b) Did step-up complete and the write succeed'
$l9bErr = if (-not $l9bDone) { Ask-Text '(b) Paste the exact error or HTTP status you saw (e.g. 403 text)' } else { '' }
$l9bHow = Ask-Text '(b) How did step-up complete or fail: idp, password, permanent-403, or other'
$results['L9.a'] = "prompt=$l9aPrompt done=$l9aDone via=$l9aHow"
$results['L9.b'] = "prompt=$l9bPrompt done=$l9bDone via=$l9bHow" + $(if ($l9bErr) { " error=$l9bErr" } else { '' })
$results['L9'] = if (-not ($l9aPrompt -and $l9aDone)) { 'FAIL - jdoe could not step up' }
    elseif ($l9bDone) { 'REPORTED - psmith CAN step up (via ' + $l9bHow + ')' }
    else { 'REPORTED - psmith CANNOT step up: step-up advantage void per the runbook, re-argue before ADR 0142 flips' }

# ---------------------------------------------------------------- L18
Section 'L18  Username-collision attack (failure is architecture-invalidating)'
Write-Host 'Setup on the DC (lab AD only), if not already done:'
Write-Host '  1. Add a foreign UPN suffix:   Set-ADForest -Identity mefor.lab -UPNSuffixes @{Add="foreign.example"}'
Write-Host '  2. Make the attacker account:  New-ADUser -Name l18attacker -SamAccountName l18attacker -UserPrincipalName administrator@foreign.example -AccountPassword (Read-Host -AsSecureString) -Enabled $true'
Write-Host '     Its preferred_username local part ("administrator") matches the privileged sAMAccountName Administrator.'
Write-Host "  3. Make sure [auth].oidc_allowed_username_domains in the engine's service config lists only $LabDomain, then restart the service."
Step 'Attack: open the federated sign-in and sign in at AD FS as administrator@foreign.example.'
$atkSession = Ask-YesNo 'Did it sign you in (any session at all)'
$atkCode = Ask-Text 'Paste the ?e= value from the address bar (or none)'
Step 'In Audit, find the newest auth.login_failed row for that attempt.'
$atkSlug = Ask-YesNo 'Does its detail carry reason username_domain_not_allowed'
Step 'Legitimate suffix: give jdoe an alternate UPN on that suffix (Set-ADUser jdoe -UserPrincipalName jdoe@foreign.example), add foreign.example to oidc_allowed_username_domains, restart the service, then sign in as jdoe@foreign.example.'
Write-Host 'Do NOT sign in as administrator@foreign.example after allowing the suffix: that is the escalation the allow-list exists to stop.'
$legitOk = Ask-YesNo 'Did jdoe@foreign.example sign in and land on /ui'
$results['L18.attack'] = "session_minted=$atkSession error=$atkCode audit_slug_seen=$atkSlug"
$results['L18.legit'] = "signed_in=$legitOk"
$results['L18'] = if ((-not $atkSession) -and $atkSlug -and $legitOk) { 'PASS' }
    elseif ($atkSession) { 'FAIL - ARCHITECTURE-INVALIDATING: the foreign-suffix principal got a session' }
    else { 'FAIL - see the detail lines' }
$notes.Add('L18 "no LDAP lookup" is not observable from the console; the audit slug is the evidence recorded.')
$notes.Add('Undo L18 setup after the run: Set-ADUser jdoe -UserPrincipalName jdoe@mefor.lab; Remove-ADUser l18attacker; remove foreign.example from oidc_allowed_username_domains.')

# ---------------------------------------------------------------- report
Section 'RESULT (send these lines back)'
$out = Join-Path $OutDir "results-274-$stamp.json"
[pscustomobject]@{ when = (Get-Date).ToString('o'); cells = $results; notes = $notes } | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 -LiteralPath $out
foreach ($k in $results.Keys) { Write-Host ("RESULT {0} = {1}" -f $k, $results[$k]) }
foreach ($n in $notes) { Write-Host "NOTE   $n" }
Write-Host ''
Write-Host "Saved: $out"
