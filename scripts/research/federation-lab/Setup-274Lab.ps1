# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Prepares the existing lab domain lab.mefor.internal on the Hyper-V host MEFORHV01 for the three
  federation lab cells that gate ADR 0142: L6a, L9 and L18 (BACKLOG #274). It adds only what those
  cells need, and -Action Undo removes only what it added.

.DESCRIPTION
  LAB ONLY. It builds no forest and no VM, and it never starts, stops, reverts or checkpoints a VM:
  every VM it reaches must already be Running, or it stops. It reaches the guests by PowerShell
  Direct, by VM name, because the host is not domain-joined and cannot resolve the lab's names.

  WHAT -Action Apply ADDS, at least:
    DC VM (default DC01), in the lab domain:
      users jdoe, asmith and psmith (psmith smartcard-required), the engine's directory lookup
      account svc274lab, and the L18 attacker l18attacker whose UPN is administrator@foreign.example;
      the groups mefor-ops and mefor-admins, unless they exist, when they are reused and said so;
      jdoe and psmith join mefor-admins, asmith joins mefor-ops (a reused group's member list then
      changes, and deleting the users on Undo takes them out again);
      the UPN suffix foreign.example on the forest, unless it is already there.
    AD FS VM (default ADFS01), on the farm:
      one application group, mefor-274lab, holding a confidential Server Application (redirect URI
      https://localhost:<EnginePort>/ui/oidc/callback; the engine always serves TLS, ADR 0172) and a
      Web API with the same identifier, whose issuance rules pass the upn and the
      authnmethodsreferences (amr) claims through, and the permission for scopes openid, profile and
      allatclaims. The client secret AD FS generates is printed ONCE to this console and stored
      nowhere.
    Engine VM (default APP01):
      the folder -EngineRoot (default C:\mefor-274lab) with its own venv, config, store key, port and
      a copy of the lab scripts; the AD FS CA in LocalMachine\Root only when the chain is not already
      trusted; one marked hosts-file line only when -FederationAddress is given.
    Host: the state file %ProgramData%\mefor-274lab\state.txt, which Undo reads to know whether it
    added the UPN suffix.

  MARKS. Every AD object it creates carries the Description in $Marker. The AD FS server
  application and Web API carry it too, and the application group's identifier, mefor-274lab, is
  itself the mark: Plan refuses Apply while it exists. The engine folder holds mefor-274lab.created, which lists
  the certificate and hosts line it added. Undo removes an object only when it carries the mark;
  an object of the same name without the mark is reported and left alone. Plan refuses before Apply
  when a user name it would create already exists unmarked.

  WHAT IT NEVER TOUCHES. The existing "MessageFoundry" service, the cluster, any pre-existing
  C:\mefor* path (its own -EngineRoot, C:\mefor-274lab by default, it creates and Undo removes),
  port 8765, any pre-existing AD object other than the two group member lists and the forest's UPN
  suffix list above, and the farm's own settings. It reads the farm, cluster and port facts and
  prints them in -Action Plan.

  CREDENTIALS. Only from Read-Host -AsSecureString: the guest administrator (MEFORLAB\Administrator
  by default, for PowerShell Direct) and, in Apply, one password per new account with a password.
  None is a parameter, none is written to a file, none is printed. The engine's store key is minted
  in the guest by `messagefoundry protect-key`, machine-scope DPAPI, and its printed copy is
  discarded.

  CIRCUIT BREAKERS (CLAUDE.md section 5). Host mode checks [Environment]::MachineName is MEFORHV01.
  Guest mode, which this script runs inside each VM over PowerShell Direct, checks the guest's
  computer name and the Hyper-V data-exchange values the host writes into it (VirtualMachineName and
  PhysicalHostName under HKLM\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters), so a guest step
  can only run inside the VM the host aimed it at.

  WHEELHOUSE CHECK. With -Wheelhouse and a Python 3.14 -GuestPython, Plan and Apply copy the
  wheelhouse to a fresh folder in the engine VM's TEMP, run `pip install --dry-run --no-index
  --find-links` there with -GuestPython (the lock with --require-hashes, then the two project wheels),
  and remove the folder. A failed dry run refuses Apply before it changes anything.

  THE README beside this file gives the owner's commands in order.

.EXAMPLE
  .\Setup-274Lab.ps1 -Action Plan -EnginePort 18443
.EXAMPLE
  .\Setup-274Lab.ps1 -Action Apply -EnginePort 18443 -Wheelhouse D:\stage\mefor-274-wheelhouse -GuestPython 'C:\Program Files\Python314\python.exe'
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('Host', 'Guest')][string]$Mode = 'Host',
    # Guest mode only, passed positionally by Invoke-Command -FilePath.
    [Parameter(Position = 1)][string]$Step = '',
    [Parameter(Position = 2)][ValidatePattern('^([A-Za-z0-9][A-Za-z0-9-]{0,14})?\z')][string]$GuestVM = '',
    [Parameter(Position = 3)][ValidatePattern('^([A-Za-z0-9][A-Za-z0-9-]{0,14})?\z')][string]$GuestComputer = '',
    [Parameter(Position = 4)][hashtable]$Data = @{},
    # Host mode.
    [ValidateSet('Plan', 'Apply', 'Undo', 'L18LegitOn', 'L18LegitOff')][string]$Action = 'Plan',
    [ValidateRange(1024, 65535)][int]$EnginePort = 0,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string]$EngineVM = 'APP01',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string]$DcVM = 'DC01',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string]$AdfsVM = 'ADFS01',
    # When a guest's computer name is not its VM name: @{ APP01 = 'OTHERNAME' }.
    [hashtable]$GuestComputerNames = @{},
    [ValidatePattern('^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z')][string]$LabDomain = 'lab.mefor.internal',
    [ValidatePattern('^[A-Za-z0-9-]{1,15}\z')][string]$NetBiosDomain = 'MEFORLAB',
    [ValidatePattern('^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z')][string]$FederationHost = 'fs.lab.mefor.internal',
    # An address for -FederationHost, written to the engine VM's hosts file with a mark, only when
    # the name does not answer from the engine VM. An RFC 5737 example: 192.0.2.10.
    [string]$FederationAddress = '',
    [ValidatePattern('^[A-Za-z]:\\[A-Za-z0-9._\\-]+\z')][string]$EngineRoot = 'C:\mefor-274lab',
    # Apply: a folder ON THIS HOST holding the wheels (README, "Build the wheelhouse").
    [string]$Wheelhouse = '',
    # Apply: the base Python 3.14 interpreter ON THE ENGINE VM; Plan lists what it finds.
    [string]$GuestPython = '',
    [ValidatePattern('^[A-Za-z0-9._-]{1,20}\z')][string]$GuestUser = 'Administrator'
)

if ($Mode -eq 'Host') {
    if ([Environment]::MachineName -ne 'MEFORHV01') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } }
} else {
    if (-not $GuestVM -or [Environment]::MachineName -ne $GuestComputer) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this guest step must run inside $GuestComputer, but this is $([Environment]::MachineName); nothing ran" } }
    # The computer name can repeat across VMs made from one template; the host writes these values.
    $kvp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
    $vmSeen = ''; $hostSeen = ''
    if ($kvp) { $vmSeen = [string]$kvp.VirtualMachineName; $hostSeen = [string]$kvp.PhysicalHostName }
    if ($vmSeen -ne $GuestVM -or $hostSeen -ne 'MEFORHV01') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run inside the Hyper-V VM $GuestVM on MEFORHV01, but this machine ($([Environment]::MachineName)) reports VM '$vmSeen' on host '$hostSeen'; nothing ran" } }
}

$ErrorActionPreference = 'Stop'
# ValidatePattern ignores case, and the engine compares host names lower-cased against
# oidc_allowed_endpoints, so a mixed-case name would make serve refuse the config it is written to.
$FederationHost = $FederationHost.ToLowerInvariant()
$LabDomain = $LabDomain.ToLowerInvariant()

# --- names and marks ------------------------------------------------------------------------------

$Marker = 'mefor-274lab: created by Setup-274Lab.ps1 for BACKLOG #274; remove with -Action Undo'
$AppGroupId = 'mefor-274lab'
$ForeignSuffix = 'foreign.example'
$AttackerSam = 'l18attacker'
$BindSam = 'svc274lab'
# Each new user: SamAccountName, whether it is smartcard-required (so takes no password), and the
# group it joins ('' for none).
$LabUsers = @(
    @{ Sam = 'jdoe'; Smartcard = $false; Group = 'mefor-admins' },
    @{ Sam = 'asmith'; Smartcard = $false; Group = 'mefor-ops' },
    @{ Sam = 'psmith'; Smartcard = $true; Group = 'mefor-admins' },
    @{ Sam = $BindSam; Smartcard = $false; Group = '' },
    @{ Sam = $AttackerSam; Smartcard = $false; Group = '' }
)
$LabGroups = @('mefor-ops', 'mefor-admins')
$EngineMarkerFile = 'mefor-274lab.created'
$CopiedScripts = @('Run-274-LabCells.ps1', 'Start-274LabEngine.ps1', 'lab274_api.py', 'README.md')

# --- pure helpers (tests lift these by the PowerShell AST and run them as written) ----------------

function ConvertTo-TomlString([string]$Value) {
    # A TOML literal string ('...'): no escapes inside, so a Windows path stays as written. Refuses a
    # value a literal string cannot hold, rather than escaping it into something else.
    if ($Value -match "['\r\n\t\x00-\x1f\x7f]") { throw "a config value holds a quote or a control character, which this writer refuses: $Value" }
    "'" + $Value + "'"
}

function ConvertTo-TomlList([string[]]$Values) {
    '[' + ((@($Values) | ForEach-Object { ConvertTo-TomlString $_ }) -join ', ') + ']'
}

function Get-LabCallback([int]$Port) {
    "https://localhost:$Port/ui/oidc/callback"
}

function Get-LabEndpoints([string]$DiscoveryJson, [string]$ExpectHost) {
    # The engine pins the endpoints (no discovery at run time), so they are read once here, from
    # the farm's own openid-configuration, never typed. Each must be https on the federation host,
    # with no query or fragment; the issuer is taken as the farm states it.
    if (-not $DiscoveryJson) { throw 'the openid-configuration was not read' }
    $doc = $DiscoveryJson | ConvertFrom-Json
    $out = [ordered]@{}
    foreach ($k in 'issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri') {
        $v = [string]$doc.$k
        if (-not $v) { throw "the openid-configuration has no $k" }
        $u = $null
        if (-not [Uri]::TryCreate($v, [UriKind]::Absolute, [ref]$u)) { throw "the openid-configuration's $k is not an absolute URL: $v" }
        if ($u.Scheme -ne 'https') { throw "the openid-configuration's $k is not https: $v" }
        if ($u.Query -or $u.Fragment) { throw "the openid-configuration's $k carries a query or fragment: $v" }
        if ($u.Host -ne $ExpectHost) { throw "the openid-configuration's $k is on $($u.Host), not $ExpectHost" }
        $out[$k] = $v
    }
    $out['allowed_hosts'] = @($ExpectHost.ToLowerInvariant())
    $out
}

function Get-PortRefusals([int]$Port, [bool]$Answered, [object[]]$Listeners, [string]$PortProxy) {
    # The brief's three refusals for the engine port, from facts the engine VM read.
    $r = @()
    if ($Answered) { $r += "port $Port answers on localhost on the engine VM" }
    if (@($Listeners).Count) { $r += "port $Port has $(@($Listeners).Count) listener row(s) on the engine VM" }
    foreach ($line in ($PortProxy -split "`r?`n")) {
        if ($line -match "(^|\s)$Port(\s|$)") { $r += "netsh interface portproxy names port ${Port}: $($line.Trim())"; break }
    }
    if ($Port -eq 8765) { $r += 'port 8765 belongs to the existing MessageFoundry service and is never used here' }
    $r
}

function Get-RecordedPort([string[]]$MarkerLines, [string]$TomlText) {
    # The engine port the install recorded: the marker's port= line (PrepareEngine writes it first),
    # else the [api] port in the lab config; 0 when neither holds one.
    foreach ($line in @($MarkerLines)) { if ([string]$line -match '^port=([0-9]+)\s*$') { return [int]$Matches[1] } }
    $section = ''
    foreach ($line in ([string]$TomlText -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^\[([A-Za-z0-9_.]+)\]$') { $section = $Matches[1]; continue }
        if ($section -eq 'api' -and $t -match '^port\s*=\s*([0-9]+)\s*(#.*)?$') { return [int]$Matches[1] }
    }
    0
}

function Get-UndoPortRefusal([int]$Typed, [int]$Recorded, [bool]$Answered, [object[]]$Listeners) {
    # Undo removes the venv the engine runs from, so it refuses while the engine is up. The port it
    # checks is the one the install recorded, never only the one typed.
    if ($Recorded -and $Typed -ne $Recorded) { return "-EnginePort $Typed is not the port this lab install recorded, $Recorded; run Undo with -EnginePort $Recorded" }
    $port = $Typed
    if ($Recorded) { $port = $Recorded }
    if ($Answered) { return "the lab engine answers on port $port; stop it with Ctrl+C in its window, then run Undo again" }
    if (@($Listeners).Count) { return "something listens on port $port ($(@($Listeners)[0])), most likely the lab engine; stop it with Ctrl+C in its window, then run Undo again" }
    ''
}

function Get-WheelhouseRefusals($Check, [string]$Vm) {
    # Turns the engine VM's pip dry runs into refusals; a missing or failed check refuses too.
    if (-not $Check) { return @("the offline install check of the wheelhouse did not run on $Vm") }
    $r = @()
    foreach ($leg in @(@('Deps', 'requirements.lock'), @('Own', 'the messagefoundry and messagefoundry-webconsole wheels'))) {
        $exit = $Check."$($leg[0])Exit"
        if ($null -eq $exit -or [int]$exit -ne 0) {
            $tail = (@(([string]$Check."$($leg[0])Text") -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -Last 3) -join ' | '
            $r += "the wheelhouse cannot install $($leg[1]) offline on $Vm (pip dry run exit '$exit'): $tail"
        }
    }
    $r
}

function Get-LabPlan($Dc, $Adfs, $Engine, [hashtable]$Want) {
    # Turns the three guests' read-only facts into the changes Apply would make and the refusals
    # that stop it. Nothing here writes; Apply makes exactly the 'add' lines below.
    $changes = New-Object System.Collections.ArrayList
    $refusals = New-Object System.Collections.ArrayList
    $notes = New-Object System.Collections.ArrayList
    foreach ($u in $LabUsers) {
        $f = $Dc.Users[$u.Sam]
        if (-not $f -or -not $f.Exists) {
            $what = "add AD user $($u.Sam)"
            if ($u.Smartcard) { $what += ' (smartcard required, no usable password)' }
            if ($u.Sam -eq $AttackerSam) { $what += " with UPN administrator@$ForeignSuffix" }
            [void]$changes.Add($what)
        } elseif ($f.Marked) { [void]$notes.Add("AD user $($u.Sam) exists with this script's mark; Apply leaves it as it is") }
        else { [void]$refusals.Add("AD user $($u.Sam) already exists without this script's mark; it is never modified, so Apply cannot make the lab's own") }
        if ($u.Group) { [void]$changes.Add("add $($u.Sam) to group $($u.Group)") }
    }
    foreach ($g in $LabGroups) {
        $f = $Dc.Groups[$g]
        if ($f -and $f.Exists) {
            $how = 'without this mark'
            if ($f.Marked) { $how = "with this script's mark" }
            [void]$notes.Add("group $g exists ($how): REUSED; only this lab's users are added to it, and Undo deletes those users, which takes them out again")
        } else { [void]$changes.Add("add AD group $g") }
    }
    if (@($Dc.UpnSuffixes) -contains $ForeignSuffix) { [void]$notes.Add("UPN suffix $ForeignSuffix is already on the forest; Apply adds nothing and Undo removes nothing") }
    else { [void]$changes.Add("add UPN suffix $ForeignSuffix to the forest (Undo removes it)") }
    if (-not $Dc.LdapsCertificate) { [void]$refusals.Add("the DC $($Dc.Fqdn) holds no Server Authentication certificate, so the engine's ldaps:// lookups cannot connect") }

    if ($Adfs.AppGroupExists) { [void]$refusals.Add("the AD FS application group $AppGroupId already exists; run -Action Undo first") }
    else {
        [void]$changes.Add("add AD FS application group $AppGroupId with a confidential Server Application, redirect URI $(Get-LabCallback $Want.Port)")
        [void]$changes.Add('add its Web API (issuance rules: upn and amr pass-through) and the openid, profile and allatclaims permission')
    }
    if ([string]$Adfs.CurrentFarmBehavior -ne '4') { [void]$notes.Add("AD FS CurrentFarmBehavior reads '$($Adfs.CurrentFarmBehavior)', not 4 as recorded on 2026-12-01") }

    foreach ($p in (Get-PortRefusals $Want.Port $Engine.PortAnswered $Engine.Listeners $Engine.PortProxy)) { [void]$refusals.Add($p) }
    if ($Engine.RootExists) {
        if ($Engine.RootMarked) { [void]$refusals.Add("$($Want.Root) already holds a lab install; run -Action Undo first") }
        else { [void]$refusals.Add("$($Want.Root) exists and is not this script's; pick another -EngineRoot") }
    } else { [void]$changes.Add("add $($Want.Root) on $($Want.EngineVM): venv, config, store key, port $($Want.Port), lab scripts") }
    if (-not $Engine.FederationAnswers) {
        if ($Want.FederationAddress) { [void]$changes.Add("add one marked hosts-file line on $($Want.EngineVM): $($Want.FederationAddress) $($Want.FederationHost)") }
        else { [void]$refusals.Add("$($Want.FederationHost) does not answer on 443 from $($Want.EngineVM); pass -FederationAddress with the AD FS node's address to add a marked hosts line") }
    } elseif ($Want.FederationAddress) { [void]$notes.Add("$($Want.FederationHost) already answers from $($Want.EngineVM); -FederationAddress is not used") }
    if (-not $Engine.AdfsChainTrusted) { [void]$changes.Add("add the AD FS issuing root to LocalMachine\Root on $($Want.EngineVM) (Undo removes it)") }
    if (-not $Engine.LdapsAnswers) { [void]$refusals.Add("$($Dc.Fqdn) does not answer on 636 from $($Want.EngineVM)") }
    if ($Want.Action -eq 'Apply') {
        if (-not $Want.GuestPython) { [void]$refusals.Add('Apply needs -GuestPython, the base Python 3.14 on the engine VM; Plan lists what it found') }
        elseif (-not $Engine.PythonOk) { [void]$refusals.Add("-GuestPython is not a Python 3.14 on $($Want.EngineVM): $($Engine.PythonVersion)") }
        if (-not $Want.WheelhouseOk) { [void]$refusals.Add('Apply needs -Wheelhouse, a folder on this host holding the messagefoundry and messagefoundry-webconsole wheels and requirements.lock') }
    }
    [pscustomobject]@{ Changes = @($changes); Refusals = @($refusals); Notes = @($notes) }
}

function New-LabGraphModule([string]$OutboundDir) {
    # serve refuses a config that declares no connection; one file outbound, inside the egress
    # allow-list, is the smallest graph that starts. Nothing routes to it.
    if ($OutboundDir -match '["\r\n]') { throw "the outbound folder holds a quote or a line break: $OutboundDir" }
    @"
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Federation lab graph (BACKLOG #274): one file outbound nothing routes to, because serve refuses
a config that declares no connection. Generated by Setup-274Lab.ps1."""

from messagefoundry import File, outbound

outbound("OB_LAB274_NOOP", File(directory=r"$OutboundDir", filename="{MSH-10}.hl7"))
"@
}

function New-LabEngineConfig([hashtable]$C) {
    # The engine's service settings. Every key is one docs/CONFIGURATION.md and
    # messagefoundry/config/settings.py name; tests start `serve` on this output.
    $root = $C.Root
    $lines = @(
        '# Federation lab engine (BACKLOG #274). Generated by Setup-274Lab.ps1; LAB ONLY, synthetic data.',
        '# Secrets are not here: Start-274LabEngine.ps1 reads the OIDC client secret and the directory',
        '# lookup password with Read-Host and hands them to this process only.',
        '',
        '[store]',
        "encryption_key_file = $(ConvertTo-TomlString "$root\store.key")",
        '',
        '[api]',
        "port = $($C.Port)",
        '',
        '[security]',
        'production_instance = false',
        '# The one loosening: under enforce a PHI instance refuses to start without verified-TLS log',
        '# forwarding to an off-box collector, and the lab has none (README, "What the engine warns").',
        "enforcement = 'warn'",
        'serve_web_console = true',
        "web_console_public_address = $(ConvertTo-TomlString "https://localhost:$($C.Port)")",
        "allowed_client_networks = $(ConvertTo-TomlList @('127.0.0.1/32', '::1/128'))",
        '',
        '[egress]',
        "allowed_file_dirs = $(ConvertTo-TomlList @("$root\outbound"))",
        '',
        '[retention]',
        'state_max_age_days = 30',
        'search_preset_days = 30',
        '',
        '[auth]',
        'ad_enabled = true',
        "ad_server = $(ConvertTo-TomlString "ldaps://$($C.DcFqdn):636")",
        "ad_domain = $(ConvertTo-TomlString $C.LabDomain)",
        "ad_user_search_base = $(ConvertTo-TomlString $C.DomainDn)",
        "ad_group_search_base = $(ConvertTo-TomlString $C.DomainDn)",
        "ad_bind_dn = $(ConvertTo-TomlString $C.BindDn)",
        'oidc_enabled = true',
        "oidc_issuer = $(ConvertTo-TomlString $C.Issuer)",
        "oidc_client_id = $(ConvertTo-TomlString $C.ClientId)",
        "oidc_authorization_endpoint = $(ConvertTo-TomlString $C.AuthorizationEndpoint)",
        "oidc_token_endpoint = $(ConvertTo-TomlString $C.TokenEndpoint)",
        "oidc_jwks_uri = $(ConvertTo-TomlString $C.JwksUri)",
        "oidc_allowed_endpoints = $(ConvertTo-TomlList $C.AllowedHosts)",
        "oidc_scopes = $(ConvertTo-TomlList @('openid', 'profile', 'allatclaims'))",
        "oidc_username_claim = 'upn'",
        "oidc_allowed_username_domains = $(ConvertTo-TomlList @($C.LabDomain))",
        '# The lab farm asserts no MFA, so the engine does not take one from the token; require_mfa',
        '# stays on, and each federated account enrols an engine authenticator instead (README).',
        'oidc_require_mfa_claim = false'
    )
    ($lines -join "`n") + "`n"
}

function Get-AdfsIssuanceRules {
    @'
@RuleName = "mefor-274lab upn pass-through"
c:[Type == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"] => issue(claim = c);

@RuleName = "mefor-274lab amr pass-through"
c:[Type == "http://schemas.microsoft.com/claims/authnmethodsreferences"] => issue(claim = c);
'@
}

# --- guest steps (run inside a VM by Invoke-Command -FilePath, in Windows PowerShell 5.1) ---------

function Invoke-Native {
    param([Parameter(Mandatory)][string]$File, [string[]]$Arguments)
    # Continue, so 5.1 does not turn a native stderr line into a terminating error before the exit
    # code is read; cleared first, so a command that never ran cannot pass on an earlier 0.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    $out = (& $File @Arguments 2>&1 | Out-String).Trim()
    $exit = $LASTEXITCODE
    if ($null -eq $exit -or $exit -ne 0) { throw "$File $($Arguments -join ' ') exited '$exit': $out" }
    $out
}

function Get-NativeText([string]$File, [string[]]$Arguments) {
    # A reading, not a step: the output whatever the exit code. Continue for Invoke-Native's reason,
    # scoped to this function so a throw cannot leave the caller at Continue.
    $ErrorActionPreference = 'Continue'
    ((& $File @Arguments 2>&1) | Out-String).Trim()
}

function Step-ReadDiscovery {
    # The farm's openid-configuration, read from the engine VM, so the same name resolution and
    # trust store the engine will use are tested.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try {
        $content = (Invoke-WebRequest -UseBasicParsing -Uri "https://$($Data.FederationHost)/adfs/.well-known/openid-configuration" -TimeoutSec 15).Content
        [pscustomobject]@{ Discovery = [string]$content; Error = '' }
    } catch [System.Net.WebException] { [pscustomobject]@{ Discovery = ''; Error = $_.Exception.Message } }
}

function Test-TcpAnswers([string]$Address, [int]$Port) {
    # On .NET Framework (5.1) the default TcpClient is IPv4-only and throws on an IPv6 literal, so
    # the socket takes the literal's own family.
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { $client = New-Object System.Net.Sockets.TcpClient ($ip.AddressFamily) }
    else { $client = New-Object System.Net.Sockets.TcpClient }
    try {
        $task = $client.ConnectAsync($Address, $Port)
        if ($task.Wait(3000)) { -not $task.IsFaulted } else { $false }
    } catch [System.AggregateException] { $false }
    catch [System.Net.Sockets.SocketException] { $false }
    finally { $client.Dispose() }
}

function Step-ProbeDc {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain
    $forest = Get-ADForest
    $users = @{}
    foreach ($u in $Data.Users) {
        $found = @(Get-ADUser -Filter "SamAccountName -eq '$u'" -Properties Description, UserPrincipalName)
        $users[$u] = [pscustomobject]@{ Exists = [bool]$found.Count; Marked = ($found.Count -eq 1 -and $found[0].Description -eq $Data.Marker); Upn = [string]($found | Select-Object -First 1).UserPrincipalName }
    }
    $groups = @{}
    foreach ($g in $Data.Groups) {
        $found = @(Get-ADGroup -Filter "SamAccountName -eq '$g'" -Properties Description)
        $groups[$g] = [pscustomobject]@{ Exists = [bool]$found.Count; Marked = ($found.Count -eq 1 -and $found[0].Description -eq $Data.Marker) }
    }
    $fqdn = "$env:COMPUTERNAME.$($domain.DNSRoot)".ToLowerInvariant()
    $ldaps = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\My' | Where-Object {
            $_.NotAfter -gt (Get-Date) -and ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.1' }) -and
            ($_.DnsNameList | Where-Object { [string]$_.Unicode -eq $fqdn })
        })
    [pscustomobject]@{
        DnsRoot = [string]$domain.DNSRoot; NetBios = [string]$domain.NetBIOSName; DomainDn = [string]$domain.DistinguishedName
        Fqdn = $fqdn; UpnSuffixes = @($forest.UPNSuffixes); Users = $users; Groups = $groups; LdapsCertificate = [bool]$ldaps.Count
    }
}

function Step-ApplyDc {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain
    $path = "CN=Users,$($domain.DistinguishedName)"
    $out = New-Object System.Collections.ArrayList
    foreach ($g in $Data.Groups) {
        if (-not @(Get-ADGroup -Filter "SamAccountName -eq '$g'").Count) {
            New-ADGroup -Name $g -SamAccountName $g -GroupScope Global -GroupCategory Security -Path $path -Description $Data.Marker
            [void]$out.Add("group added: $g")
        } else { [void]$out.Add("group reused: $g") }
    }
    $forest = Get-ADForest
    $suffixAdded = $false
    if (@($forest.UPNSuffixes) -notcontains $Data.ForeignSuffix) {
        Set-ADForest -Identity $forest -UPNSuffixes @{ Add = $Data.ForeignSuffix }
        $suffixAdded = $true
        [void]$out.Add("UPN suffix added: $($Data.ForeignSuffix)")
    }
    foreach ($u in $Data.Users) {
        $sam = $u.Sam
        $kept = @(Get-ADUser -Filter "SamAccountName -eq '$sam'" -Properties Description, MemberOf)
        if ($kept.Count) {
            # Only a marked user reaches here (Plan refuses an unmarked one); an earlier Apply that
            # stopped before its membership gets it now, as the plan says.
            [void]$out.Add("user kept: $sam")
            if ($kept[0].Description -eq $Data.Marker -and -not $u.Smartcard -and -not (Get-ADUser -Identity $kept[0] -Properties Enabled).Enabled) {
                # An earlier Apply whose password the domain policy refused left it created and
                # disabled; it gets the password entered now.
                Set-ADAccountPassword -Identity $kept[0] -Reset -NewPassword $Data.Passwords[$sam]
                Enable-ADAccount -Identity $kept[0]
                [void]$out.Add("user enabled with the new password: $sam")
            }
            if ($u.Group -and $kept[0].Description -eq $Data.Marker) {
                $group = Get-ADGroup -Identity $u.Group
                if (@($kept[0].MemberOf) -notcontains $group.DistinguishedName) { Add-ADGroupMember -Identity $group -Members $kept[0]; [void]$out.Add("member added: $sam to $($u.Group)") }
            }
            continue
        }
        $upn = "$sam@$($Data.LabDomain)"
        if ($sam -eq $Data.AttackerSam) { $upn = "administrator@$($Data.ForeignSuffix)" }
        $new = @{ Name = $sam; SamAccountName = $sam; UserPrincipalName = $upn; EmailAddress = "$sam@$($Data.LabDomain)"; Path = $path; Description = $Data.Marker }
        if (-not $u.Smartcard) {
            New-ADUser @new -AccountPassword $Data.Passwords[$sam] -Enabled $true
        } else {
            # A smartcard-required account: AD gives it a random password nobody holds.
            New-ADUser @new -Enabled $false
            Set-ADUser -Identity $sam -SmartcardLogonRequired $true
            Enable-ADAccount -Identity $sam
        }
        [void]$out.Add("user added: $sam ($upn)")
        if ($u.Group) { Add-ADGroupMember -Identity $u.Group -Members $sam; [void]$out.Add("member added: $sam to $($u.Group)") }
    }
    $bind = Get-ADUser -Identity $Data.BindSam
    [pscustomobject]@{ Lines = @($out); SuffixAdded = $suffixAdded; BindDn = [string]$bind.DistinguishedName }
}

function Step-UndoDc {
    Import-Module ActiveDirectory
    $out = New-Object System.Collections.ArrayList
    foreach ($u in $Data.Users) {
        $found = @(Get-ADUser -Filter "SamAccountName -eq '$u'" -Properties Description)
        if (-not $found.Count) { [void]$out.Add("user absent: $u") }
        elseif ($found[0].Description -eq $Data.Marker) { Remove-ADUser -Identity $found[0] -Confirm:$false; [void]$out.Add("user removed: $u") }
        else { [void]$out.Add("user LEFT, it has no mark: $u") }
    }
    foreach ($g in $Data.Groups) {
        $found = @(Get-ADGroup -Filter "SamAccountName -eq '$g'" -Properties Description)
        if (-not $found.Count) { [void]$out.Add("group absent: $g") }
        elseif ($found[0].Description -eq $Data.Marker) { Remove-ADGroup -Identity $found[0] -Confirm:$false; [void]$out.Add("group removed: $g") }
        else { [void]$out.Add("group kept, it was there before: $g") }
    }
    if ($Data.RemoveSuffix -and @((Get-ADForest).UPNSuffixes) -notcontains $Data.ForeignSuffix) { [void]$out.Add("UPN suffix absent: $($Data.ForeignSuffix)") }
    elseif ($Data.RemoveSuffix) {
        $users = @(Get-ADUser -Filter "UserPrincipalName -like '*@$($Data.ForeignSuffix)'")
        if ($users.Count) { [void]$out.Add("UPN suffix $($Data.ForeignSuffix) kept: $($users.Count) account(s) still use it") }
        else { Set-ADForest -Identity (Get-ADForest) -UPNSuffixes @{ Remove = $Data.ForeignSuffix }; [void]$out.Add("UPN suffix removed: $($Data.ForeignSuffix)") }
    }
    @($out)
}

function Step-L18Legit {
    Import-Module ActiveDirectory
    $u = Get-ADUser -Identity 'jdoe' -Properties Description, UserPrincipalName
    if ($u.Description -ne $Data.Marker) { throw 'jdoe has no mark from this script; it is not changed' }
    $upn = "jdoe@$($Data.Suffix)"
    Set-ADUser -Identity $u -UserPrincipalName $upn
    "jdoe UPN is now $upn (was $($u.UserPrincipalName))"
}

function Step-ProbeAdfs {
    $farm = Get-AdfsFarmInformation
    $props = Get-AdfsProperties
    $sync = $null
    try { $sync = Get-AdfsSyncProperties } catch [System.Management.Automation.RuntimeException] { $sync = $null }
    $group = @(Get-AdfsApplicationGroup | Where-Object { $_.ApplicationGroupIdentifier -eq $Data.AppGroupId })
    $servers = @()
    if ($group.Count) { $servers = @(Get-AdfsServerApplication | Where-Object { $_.ApplicationGroupIdentifier -eq $Data.AppGroupId }) }
    $comm = Get-AdfsCertificate -CertificateType 'Service-Communications' | Select-Object -First 1
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.Build($comm.Certificate)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    [pscustomobject]@{
        CurrentFarmBehavior = [string]$farm.CurrentFarmBehavior
        FarmNodes = @($farm.FarmNodes | ForEach-Object { [string]$_ })
        HostName = [string]$props.HostName; Identifier = [string]$props.Identifier; IdTokenIssuer = [string]$props.IdTokenIssuer
        SyncRole = [string]$(if ($sync) { $sync.Role } else { 'none returned' })
        AppGroupExists = [bool]$group.Count
        RedirectUris = @($servers | ForEach-Object { $_.RedirectUri } | Where-Object { $_ })
        ServerMarked = [bool](@($servers | Where-Object { $_.Description -eq $Data.Marker }).Count)
        ServiceCertificate = [byte[]]$comm.Certificate.RawData
        RootCertificate = [byte[]]$root.RawData
        RootSubject = [string]$root.Subject
    }
}

function Step-ApplyAdfs {
    New-AdfsApplicationGroup -Name 'MEFOR 274 federation lab' -ApplicationGroupIdentifier $Data.AppGroupId | Out-Null
    $add = @{ ApplicationGroupIdentifier = $Data.AppGroupId; Name = 'MEFOR 274 lab engine'; Identifier = $Data.ClientId; RedirectUri = $Data.RedirectUri; GenerateClientSecret = $true; Description = $Data.Marker }
    # Whether the cmdlet emits its object without -PassThru is not read on this farm; ask for it
    # where the parameter exists.
    if ((Get-Command Add-AdfsServerApplication).Parameters.ContainsKey('PassThru')) { $add['PassThru'] = $true }
    $server = Add-AdfsServerApplication @add
    if (-not ([string]$server.ClientSecret)) { throw 'AD FS returned no client secret; run -Action Undo, then Apply again' }
    Add-AdfsWebApiApplication -ApplicationGroupIdentifier $Data.AppGroupId -Name 'MEFOR 274 lab engine API' -Identifier $Data.ClientId -IssuanceTransformRules $Data.Rules -AccessControlPolicyName 'Permit everyone' -Description $Data.Marker | Out-Null
    Grant-AdfsApplicationPermission -ClientRoleIdentifier $Data.ClientId -ServerRoleIdentifier $Data.ClientId -ScopeNames @('openid', 'profile', 'allatclaims') | Out-Null
    [pscustomobject]@{ ClientSecret = [string]$server.ClientSecret }
}

function Step-UndoAdfs {
    $group = @(Get-AdfsApplicationGroup | Where-Object { $_.ApplicationGroupIdentifier -eq $Data.AppGroupId })
    if (-not $group.Count) { return "AD FS application group absent: $($Data.AppGroupId)" }
    # The group's identifier is the mark: Plan refuses Apply while a group of that identifier exists,
    # so one that exists now was made by Apply, even one whose server application was never added.
    $servers = @(Get-AdfsServerApplication | Where-Object { $_.ApplicationGroupIdentifier -eq $Data.AppGroupId })
    foreach ($s in $servers) {
        foreach ($p in @(Get-AdfsApplicationPermission | Where-Object { $_.ClientRoleIdentifier -eq $s.Identifier })) {
            Revoke-AdfsApplicationPermission -TargetIdentifier $p.ObjectIdentifier
        }
    }
    Remove-AdfsApplicationGroup -TargetApplicationGroupIdentifier $Data.AppGroupId
    "AD FS application group removed: $($Data.AppGroupId)"
}

function Get-EngineMarkerPath { Join-Path $Data.Root $EngineMarkerFile }

function Step-ProbeEngine {
    $port = [int]$Data.Port
    $listeners = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" })
    $proxy = Invoke-Native 'netsh.exe' @('interface', 'portproxy', 'show', 'all')
    $answered = (Test-TcpAnswers '127.0.0.1' $port) -or (Test-TcpAnswers '::1' $port)
    $svc = Get-Service -Name 'MessageFoundry' -ErrorAction SilentlyContinue
    $cluster = 'no FailoverClusters module'
    if (Get-Module -ListAvailable -Name FailoverClusters) {
        try { $cluster = (@(Get-ClusterGroup -ErrorAction Stop | ForEach-Object { "$($_.Name)=$($_.State)@$($_.OwnerNode)" }) -join '; ') }
        catch [System.Management.Automation.RuntimeException] { $cluster = "unreadable: $($_.Exception.Message)" }
    }
    $p8765 = @(Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue).Count
    $pythons = ''
    if (Get-Command py.exe -ErrorAction SilentlyContinue) { $pythons = Get-NativeText 'py.exe' @('-0p') }
    $pyVersion = ''
    $pyOk = $false
    if ($Data.Python) {
        if (Test-Path -LiteralPath $Data.Python) {
            $pyVersion = Get-NativeText $Data.Python @('-c', 'import sys; print(sys.version.split()[0])')
            $pyOk = $pyVersion -match '^3\.14\.'
        } else { $pyVersion = 'no such file' }
    }
    $fsAnswers = Test-TcpAnswers $Data.FederationHost 443
    $read = [pscustomobject]@{ Discovery = ''; Error = '' }
    $trusted = $false
    if ($fsAnswers) { $read = Step-ReadDiscovery }
    if ($Data.ServiceCertificate) {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$Data.ServiceCertificate)
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain $true
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $trusted = $chain.Build($cert)
    }
    $rootExists = Test-Path -LiteralPath $Data.Root
    [pscustomobject]@{
        Computer = $env:COMPUTERNAME; Domain = [string](Get-CimInstance Win32_ComputerSystem).Domain
        PortAnswered = [bool]$answered; Listeners = $listeners; PortProxy = $proxy
        ExistingService = [string]$(if ($svc) { "$($svc.Status), start type $($svc.StartType)" } else { 'absent' })
        Cluster = $cluster; Port8765Listeners = $p8765; Pythons = $pythons; PythonVersion = $pyVersion; PythonOk = $pyOk
        FederationAnswers = [bool]$fsAnswers; Discovery = $read.Discovery; DiscoveryError = $read.Error
        AdfsChainTrusted = [bool]$trusted; LdapsAnswers = [bool](Test-TcpAnswers $Data.DcFqdn 636)
        RootExists = $rootExists; RootMarked = ($rootExists -and (Test-Path -LiteralPath (Get-EngineMarkerPath)))
    }
}

function Write-Utf8([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}

function Step-PrepareEngine {
    # Makes the folder and records what it adds, before anything is copied in.
    if (Test-Path -LiteralPath $Data.Root) { throw "$($Data.Root) already exists; nothing was changed" }
    $null = New-Item -ItemType Directory -Path $Data.Root
    # The marker first, so a failure in any later line still leaves a folder Undo recognises; each
    # change below is recorded in it before it is made.
    $marker = Get-EngineMarkerPath
    # The port too, so Undo checks the port this install uses, not only the one typed at Undo.
    Write-Utf8 $marker "marker=$($Data.Marker)`nport=$([int]$Data.Port)`n"
    # Administrators and SYSTEM only, owned by Administrators, as install-service.ps1 does.
    $null = Invoke-Native 'icacls.exe' @($Data.Root, '/setowner', '*S-1-5-32-544')
    $null = Invoke-Native 'icacls.exe' @($Data.Root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    foreach ($d in 'config', 'outbound', 'environments', 'wheelhouse', 'lab') { $null = New-Item -ItemType Directory -Path (Join-Path $Data.Root $d) }
    Write-Utf8 (Join-Path $Data.Root 'config\lab274.py') $Data.GraphPy
    Write-Utf8 (Join-Path $Data.Root 'environments\lab.toml') "# lab: no env() values`n"
    $out = @("folder added: $($Data.Root)")
    if ($Data.RootCertificate) {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$Data.RootCertificate)
        if (-not @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root' | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
            Add-Content -LiteralPath $marker -Value "root=$($cert.Thumbprint)" -Encoding ASCII
            $store.Open('ReadWrite')
            try { $store.Add($cert) } finally { $store.Close() }
            $out += "trusted in LocalMachine\Root: $($cert.Subject) $($cert.Thumbprint)"
        }
    }
    if ($Data.HostsLine) {
        $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        Add-Content -LiteralPath $marker -Value "hosts=$($Data.HostsLine)" -Encoding ASCII
        # Its own line even when the file does not end with a line break.
        $text = [IO.File]::ReadAllText($hosts)
        $lead = ''
        if ($text.Length -and -not $text.EndsWith("`n")) { $lead = "`r`n" }
        [IO.File]::AppendAllText($hosts, "$lead$($Data.HostsLine)`r`n", [Text.Encoding]::ASCII)
        $out += "hosts line added: $($Data.HostsLine)"
    }
    $out
}

function Step-InstallEngine {
    $root = $Data.Root
    if (-not (Test-Path -LiteralPath (Get-EngineMarkerPath))) { throw "$root holds no lab marker; nothing was installed" }
    $venv = Join-Path $root 'venv'
    $null = Invoke-Native $Data.Python @('-m', 'venv', $venv)
    $py = Join-Path $venv 'Scripts\python.exe'
    $wh = Join-Path $root 'wheelhouse'
    # Dependencies first, against the lock's hashes; then the two project wheels without deps.
    $null = Invoke-Native $py @('-m', 'pip', 'install', '--no-index', '--find-links', $wh, '--require-hashes', '-r', (Join-Path $wh 'requirements.lock'))
    $wheels = @(Get-ChildItem -LiteralPath $wh -Filter 'messagefoundry*.whl' | ForEach-Object { $_.FullName })
    if ($wheels.Count -lt 2) { throw "the wheelhouse holds $($wheels.Count) messagefoundry wheel(s), not the engine and the web console" }
    $null = Invoke-Native $py (@('-m', 'pip', 'install', '--no-index', '--no-deps') + $wheels)
    # Machine-scope DPAPI, ACL'd to SYSTEM and Administrators. The key it prints is discarded: the
    # lab store holds synthetic data and is thrown away by Undo.
    $null = Invoke-Native $py @('-I', '-m', 'messagefoundry', 'protect-key', '--generate', '--out', (Join-Path $root 'store.key'))
    $version = Invoke-Native $py @('-I', '-c', 'import importlib.metadata as m; print(m.version(''messagefoundry''), m.version(''messagefoundry-webconsole''))')
    "engine installed in $venv (messagefoundry, messagefoundry-webconsole: $version)"
}

function Invoke-NativeResult([string]$File, [string[]]$Arguments) {
    # A step whose failure is a finding to report, not a throw: the exit code and the output. Cleared
    # first, as Invoke-Native does, so a command that never ran cannot pass on an earlier 0.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = $null
    $text = ((& $File @Arguments 2>&1) | Out-String).Trim()
    $exit = $LASTEXITCODE
    if ($null -eq $exit) { $exit = -1 }
    [pscustomobject]@{ Exit = [int]$exit; Text = $text }
}

function Step-CheckWheelhouse {
    # Plan's offline install check: a pip dry run with the engine VM's own -GuestPython against the
    # copy the host just put in this user's TEMP, the way InstallEngine installs. Installs nothing,
    # and removes the copy.
    $dir = [string]$Data.Dir
    if (-not $dir.StartsWith((Join-Path $env:TEMP 'mefor-274lab-wheelcheck-'), [StringComparison]::OrdinalIgnoreCase)) { throw "the wheelhouse check folder is not this script's: $dir" }
    try {
        $common = @('-m', 'pip', 'install', '--dry-run', '--ignore-installed', '--no-index', '--no-cache-dir', '--disable-pip-version-check', '--find-links', $dir)
        $deps = Invoke-NativeResult $Data.Python ($common + @('--require-hashes', '-r', (Join-Path $dir 'requirements.lock')))
        $wheels = @(Get-ChildItem -LiteralPath $dir -Filter 'messagefoundry*.whl' | ForEach-Object { $_.FullName })
        $own = Invoke-NativeResult $Data.Python ($common + @('--no-deps') + $wheels)
        [pscustomobject]@{ DepsExit = $deps.Exit; DepsText = $deps.Text; OwnExit = $own.Exit; OwnText = $own.Text }
    } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Step-UndoEngine {
    $root = $Data.Root
    $marker = Get-EngineMarkerPath
    if (-not (Test-Path -LiteralPath $root)) { return "folder absent: $root" }
    if (-not (Test-Path -LiteralPath $marker)) { return "folder LEFT, it has no mark from this script: $root" }
    # The port the install recorded (marker, else config), not only the -EnginePort typed at Undo.
    # Any listener or answer on it refuses: the venv's python.exe is a launcher, so the process that
    # owns the socket is the base interpreter, outside the root, and cannot be matched by path.
    $toml = ''
    $config = Join-Path $root 'messagefoundry.toml'
    if (Test-Path -LiteralPath $config) { $toml = [IO.File]::ReadAllText($config) }
    $recorded = Get-RecordedPort @(Get-Content -LiteralPath $marker) $toml
    $port = [int]$Data.Port
    $out = @()
    if ($recorded) { $port = $recorded } else { $out += "no port recorded in $root; checked -EnginePort $port only" }
    $rows = @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "pid $($_.OwningProcess)" })
    $answered = (Test-TcpAnswers '127.0.0.1' $port) -or (Test-TcpAnswers '::1' $port)
    $refusal = Get-UndoPortRefusal ([int]$Data.Port) $recorded $answered $rows
    if ($refusal) { throw "STOP     $refusal; nothing was removed" }
    foreach ($line in Get-Content -LiteralPath $marker) {
        if ($line.StartsWith('root=')) {
            $thumb = $line.Substring(5)
            $cert = Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root' | Where-Object { $_.Thumbprint -eq $thumb }
            if ($cert) { Remove-Item -LiteralPath "Cert:\LocalMachine\Root\$thumb"; $out += "root certificate removed: $thumb" }
        } elseif ($line.StartsWith('hosts=')) {
            $want = $line.Substring(6)
            $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            $kept = @(Get-Content -LiteralPath $hosts | Where-Object { $_ -ne $want })
            Set-Content -LiteralPath $hosts -Value $kept -Encoding ASCII
            $out += "hosts line removed: $want"
        }
    }
    # The marker last, so a removal that stops on an open file leaves a folder the next Undo still
    # recognises as this lab's.
    Get-ChildItem -LiteralPath $root -Force | Where-Object { $_.Name -ne $EngineMarkerFile } | Remove-Item -Recurse -Force
    Remove-Item -LiteralPath $root -Recurse -Force
    $out + "folder removed: $root"
}

function Invoke-GuestStep([string]$Name) {
    switch ($Name) {
        'ProbeDc' { Step-ProbeDc }
        'ApplyDc' { Step-ApplyDc }
        'UndoDc' { Step-UndoDc }
        'L18Legit' { Step-L18Legit }
        'ProbeAdfs' { Step-ProbeAdfs }
        'ApplyAdfs' { Step-ApplyAdfs }
        'UndoAdfs' { Step-UndoAdfs }
        'ProbeEngine' { Step-ProbeEngine }
        'ReadDiscovery' { Step-ReadDiscovery }
        'PrepareEngine' { Step-PrepareEngine }
        'InstallEngine' { Step-InstallEngine }
        'CheckWheelhouse' { Step-CheckWheelhouse }
        'UndoEngine' { Step-UndoEngine }
        default { throw "unknown guest step '$Name'" }
    }
}

# --- host mode (MEFORHV01) ------------------------------------------------------------------------

$StateDir = Join-Path $env:ProgramData 'mefor-274lab'
$StateFile = Join-Path $StateDir 'state.txt'

function Get-GuestComputer([string]$Vm) {
    if ($GuestComputerNames.ContainsKey($Vm)) { [string]$GuestComputerNames[$Vm] } else { $Vm }
}

function Invoke-Guest($Credential, [string]$Vm, [string]$Name, [hashtable]$Payload) {
    Invoke-Command -VMName $Vm -Credential $Credential -FilePath $PSCommandPath -ArgumentList 'Guest', $Name, $Vm, (Get-GuestComputer $Vm), $Payload
}

function Read-Secret([string]$Prompt) {
    $s = Read-Host -AsSecureString $Prompt
    if (-not $s -or $s.Length -eq 0) { throw "STOP     nothing was entered for: $Prompt; nothing more ran" }
    $s
}

function Assert-VmsRunning {
    $all = @(Get-VM)
    foreach ($vm in @($DcVM, $AdfsVM, $EngineVM)) {
        $found = @($all | Where-Object { $_.Name -eq $vm })
        if ($found.Count -ne 1) { throw "STOP     $($found.Count) VMs are named $vm, not 1; nothing ran" }
        if ($found[0].State -ne 'Running') { throw "STOP     $vm is $($found[0].State), not Running; this script never starts a VM; nothing ran" }
    }
}

function Write-Facts($Dc, $Adfs, $Engine) {
    Write-Host '---- facts read (nothing was changed to read them) ----'
    Write-Host "domain: $($Dc.DnsRoot) NetBIOS $($Dc.NetBios) DN $($Dc.DomainDn); DC $($Dc.Fqdn); LDAPS certificate on the DC: $($Dc.LdapsCertificate); UPN suffixes: $(@($Dc.UpnSuffixes) -join ', ')"
    foreach ($k in $Dc.Users.Keys) { Write-Host "user $($k): exists=$($Dc.Users[$k].Exists) marked=$($Dc.Users[$k].Marked) upn=$($Dc.Users[$k].Upn)" }
    foreach ($k in $Dc.Groups.Keys) { Write-Host "group $($k): exists=$($Dc.Groups[$k].Exists) marked=$($Dc.Groups[$k].Marked)" }
    Write-Host "AD FS farm: CurrentFarmBehavior $($Adfs.CurrentFarmBehavior); nodes $(@($Adfs.FarmNodes) -join ', '); HostName $($Adfs.HostName); Identifier $($Adfs.Identifier); IdTokenIssuer $($Adfs.IdTokenIssuer); sync role $($Adfs.SyncRole)"
    Write-Host "AD FS application group $($AppGroupId): exists=$($Adfs.AppGroupExists) marked=$($Adfs.ServerMarked) redirect URIs: $(@($Adfs.RedirectUris) -join ', ')"
    Write-Host "AD FS service certificate root: $($Adfs.RootSubject); trusted on $($EngineVM): $($Engine.AdfsChainTrusted)"
    Write-Host "engine VM $($EngineVM): computer $($Engine.Computer), domain $($Engine.Domain)"
    Write-Host "  port $($EnginePort): answers=$($Engine.PortAnswered) listeners=$(@($Engine.Listeners).Count) $(@($Engine.Listeners) -join '; ')"
    Write-Host "  netsh interface portproxy show all: $(if ($Engine.PortProxy) { ($Engine.PortProxy -replace '\s+', ' ') } else { '(empty)' })"
    Write-Host "  existing MessageFoundry service (read only): $($Engine.ExistingService); port 8765 listener rows: $($Engine.Port8765Listeners)"
    Write-Host "  cluster groups (read only): $($Engine.Cluster)"
    Write-Host "  Python found by py -0p: $(if ($Engine.Pythons) { ($Engine.Pythons -replace '\s+', ' ') } else { '(py launcher absent)' })"
    if ($GuestPython) { Write-Host "  -GuestPython: $($Engine.PythonVersion)" }
    Write-Host "  $($FederationHost):443 answers=$($Engine.FederationAnswers); openid-configuration read=$([bool]$Engine.Discovery) $($Engine.DiscoveryError)"
    Write-Host "  $($Dc.Fqdn):636 answers=$($Engine.LdapsAnswers)"
    Write-Host "  $($EngineRoot): exists=$($Engine.RootExists) marked=$($Engine.RootMarked)"
}

function Test-WheelhouseOffline($Credential) {
    # Copies -Wheelhouse to a fresh folder in the engine VM's TEMP, runs the CheckWheelhouse dry run
    # there, and removes the folder whatever happens. Nothing else on the VM changes.
    $session = New-PSSession -VMName $EngineVM -Credential $Credential
    try {
        $dir = Invoke-Command -Session $session -ScriptBlock {
            $d = Join-Path $env:TEMP ('mefor-274lab-wheelcheck-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $d
            $d
        }
        try {
            Copy-Item -ToSession $session -Path (Join-Path $Wheelhouse '*') -Destination $dir -Recurse
            Invoke-Guest $Credential $EngineVM 'CheckWheelhouse' @{ Dir = $dir; Python = $GuestPython }
        } finally {
            Invoke-Command -Session $session -ArgumentList $dir -ScriptBlock {
                param($d)
                if ($d -like '*\mefor-274lab-wheelcheck-*' -and (Test-Path -LiteralPath $d)) { Remove-Item -LiteralPath $d -Recurse -Force }
            }
        }
    } finally { Remove-PSSession -Session $session }
}

function Test-SuffixAddedHere {
    # Apply's one state line: whether it, not someone before it, added the UPN suffix.
    (Test-Path -LiteralPath $StateFile) -and (@(Get-Content -LiteralPath $StateFile) -contains "suffix-added=$ForeignSuffix")
}

function Invoke-HostAction {
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'STOP     run this from PowerShell started with Run as administrator; nothing ran'
    }
    if ($Action -in 'Plan', 'Apply', 'Undo' -and -not $EnginePort) { throw 'STOP     -EnginePort is required (no default); nothing ran' }
    $parsedAddress = $null
    if ($FederationAddress -and -not [System.Net.IPAddress]::TryParse($FederationAddress, [ref]$parsedAddress)) { throw "STOP     -FederationAddress '$FederationAddress' is not an IP address; nothing ran" }
    Import-Module Hyper-V
    Assert-VmsRunning
    $cred = New-Object System.Management.Automation.PSCredential ("$NetBiosDomain\$GuestUser", (Read-Secret "Password for $NetBiosDomain\$GuestUser (PowerShell Direct into $DcVM, $AdfsVM and $EngineVM)"))
    $names = @($LabUsers | ForEach-Object { $_.Sam })

    if ($Action -in 'L18LegitOn', 'L18LegitOff') {
        $suffix = $LabDomain
        if ($Action -eq 'L18LegitOn') { $suffix = $ForeignSuffix }
        Invoke-Guest $cred $DcVM 'L18Legit' @{ Marker = $Marker; Suffix = $suffix } | Write-Host
        return
    }

    $dc = Invoke-Guest $cred $DcVM 'ProbeDc' @{ Users = $names; Groups = $LabGroups; Marker = $Marker }
    $adfs = Invoke-Guest $cred $AdfsVM 'ProbeAdfs' @{ AppGroupId = $AppGroupId; Marker = $Marker }
    $engine = Invoke-Guest $cred $EngineVM 'ProbeEngine' @{
        Port = $EnginePort; Root = $EngineRoot; FederationHost = $FederationHost; DcFqdn = $dc.Fqdn; Python = $GuestPython
        ServiceCertificate = [byte[]]$adfs.ServiceCertificate
    }
    if ($dc.DnsRoot -ne $LabDomain) { throw "STOP     $DcVM is in '$($dc.DnsRoot)', not $LabDomain; nothing ran" }
    if ($engine.Domain -ne $LabDomain) { throw "STOP     $EngineVM is joined to '$($engine.Domain)', not $LabDomain; nothing ran" }
    Write-Facts $dc $adfs $engine

    if ($Action -eq 'Undo') {
        Write-Host '---- Undo ----'
        Invoke-Guest $cred $EngineVM 'UndoEngine' @{ Root = $EngineRoot; Port = $EnginePort } | ForEach-Object { Write-Host $_ }
        Invoke-Guest $cred $AdfsVM 'UndoAdfs' @{ AppGroupId = $AppGroupId; Marker = $Marker } | ForEach-Object { Write-Host $_ }
        $lines = @(Invoke-Guest $cred $DcVM 'UndoDc' @{ Users = $names; Groups = $LabGroups; Marker = $Marker; ForeignSuffix = $ForeignSuffix; RemoveSuffix = (Test-SuffixAddedHere) })
        $lines | ForEach-Object { Write-Host $_ }
        # Kept while the suffix this lab added is still on the forest, so a later Undo removes it.
        if ((Test-Path -LiteralPath $StateFile) -and -not @($lines | Where-Object { $_ -like "UPN suffix $ForeignSuffix kept*" }).Count) { Remove-Item -LiteralPath $StateFile }
        Write-Host 'UNDO DONE'
        return
    }

    $wheelOk = $false
    if ($Wheelhouse -and (Test-Path -LiteralPath (Join-Path $Wheelhouse 'requirements.lock'))) {
        $wheelOk = @(Get-ChildItem -LiteralPath $Wheelhouse -Filter 'messagefoundry*.whl').Count -ge 2
    }
    $want = @{
        Action = $Action; Port = $EnginePort; Root = $EngineRoot; EngineVM = $EngineVM; FederationHost = $FederationHost
        FederationAddress = $FederationAddress; GuestPython = $GuestPython; WheelhouseOk = $wheelOk
    }
    $plan = Get-LabPlan $dc $adfs $engine $want
    # A wheelhouse that only looks complete is not enough: pip on the engine VM must install it
    # offline, before Apply changes anything.
    if ($wheelOk -and $GuestPython -and $engine.PythonOk) {
        Write-Host "checking the wheelhouse with a pip dry run on $EngineVM (a TEMP copy, removed after)..."
        foreach ($r in @(Get-WheelhouseRefusals (Test-WheelhouseOffline $cred) $EngineVM)) { $plan.Refusals += $r }
    } elseif ($Wheelhouse) { $plan.Notes += 'the wheelhouse was not checked with a pip dry run: that needs a complete -Wheelhouse and a Python 3.14 -GuestPython' }
    $endpoints = $null
    if ($engine.Discovery) {
        try { $endpoints = Get-LabEndpoints $engine.Discovery $FederationHost }
        catch [System.Management.Automation.RuntimeException] { $plan.Refusals += "openid-configuration: $($_.Exception.Message)" }
    } elseif ($engine.FederationAnswers -and $engine.AdfsChainTrusted) { $plan.Refusals += "the openid-configuration did not load from $($EngineVM): $($engine.DiscoveryError)" }
    elseif ($engine.FederationAnswers) { $plan.Notes += "the openid-configuration did not load from $EngineVM, whose trust store lacks the AD FS root ($($engine.DiscoveryError)); Apply reads it after adding the root" }
    if ($endpoints) { Write-Host "issuer (from the farm's openid-configuration): $($endpoints.issuer)" }
    Write-Host '---- changes Apply would make ----'
    $plan.Changes | ForEach-Object { Write-Host "  $_" }
    Write-Host '---- notes ----'
    $plan.Notes | ForEach-Object { Write-Host "  $_" }
    if ($plan.Refusals.Count) {
        Write-Host '---- refusals ----'
        $plan.Refusals | ForEach-Object { Write-Host "  REFUSED  $_" }
    }
    if ($Action -eq 'Plan') { Write-Host 'PLAN ONLY: nothing was changed'; return }
    if ($plan.Refusals.Count) { throw 'STOP     Apply refused for the reasons above; nothing was changed' }
    if ((Read-Host "Type APPLY to make the changes listed above") -cne 'APPLY') { Write-Host 'nothing was changed'; return }

    # Secrets first, so a refused prompt changes nothing.
    $passwords = @{}
    foreach ($u in $LabUsers) {
        if (-not $u.Smartcard) { $passwords[$u.Sam] = Read-Secret "Password for the new lab account $($u.Sam) (synthetic, lab only)" }
    }

    $hostsLine = ''
    if (-not $engine.FederationAnswers) { $hostsLine = "$FederationAddress $FederationHost # mefor-274lab" }
    $clientId = [guid]::NewGuid().ToString()

    # Recorded BEFORE ApplyDc, which adds the suffix ahead of the users, so an ApplyDc that fails
    # after that still leaves Undo the record. Undo removes the suffix only when no account uses it.
    $null = New-Item -ItemType Directory -Force -Path $StateDir
    if (@($dc.UpnSuffixes) -notcontains $ForeignSuffix) { Set-Content -LiteralPath $StateFile -Value "suffix-added=$ForeignSuffix" -Encoding ASCII }
    $applied = Invoke-Guest $cred $DcVM 'ApplyDc' @{
        Users = $LabUsers; Groups = $LabGroups; Marker = $Marker; LabDomain = $LabDomain; ForeignSuffix = $ForeignSuffix
        AttackerSam = $AttackerSam; BindSam = $BindSam; Passwords = $passwords
    }
    $applied.Lines | ForEach-Object { Write-Host "  $_" }

    $rootCert = $null
    if (-not $engine.AdfsChainTrusted) { $rootCert = [byte[]]$adfs.RootCertificate }
    # The config is written once, below, after the endpoints are known.
    $null = Invoke-Guest $cred $EngineVM 'PrepareEngine' @{ Root = $EngineRoot; Port = $EnginePort; Marker = $Marker; GraphPy = (New-LabGraphModule "$EngineRoot\outbound"); RootCertificate = $rootCert; HostsLine = $hostsLine }
    if (-not $endpoints) {
        # Only after the hosts line or the root PrepareEngine just added: it loads now, or Apply stops.
        $read = Invoke-Guest $cred $EngineVM 'ReadDiscovery' @{ FederationHost = $FederationHost }
        if (-not $read.Discovery) { throw "STOP     the openid-configuration did not load from $EngineVM after PrepareEngine: $($read.Error); run -Action Undo" }
        $endpoints = Get-LabEndpoints $read.Discovery $FederationHost
    }
    $ac = Invoke-Guest $cred $AdfsVM 'ApplyAdfs' @{
        AppGroupId = $AppGroupId; ClientId = $clientId; RedirectUri = (Get-LabCallback $EnginePort); Rules = (Get-AdfsIssuanceRules); Marker = $Marker
    }
    # At once, before the steps that can still fail: AD FS shows the secret only here.
    Write-Host ''
    Write-Host '==================== OIDC CLIENT SECRET ====================' -ForegroundColor Yellow
    Write-Host 'COPY THIS NOW; SHOWN ONCE. It is stored nowhere, and Apply carries on below it.' -ForegroundColor Yellow
    Write-Host 'Start-274LabEngine.ps1 asks for it at every start.' -ForegroundColor Yellow
    Write-Host "Client id: $clientId"
    Write-Host "CLIENT SECRET: $($ac.ClientSecret)"
    Write-Host '============================================================' -ForegroundColor Yellow
    Write-Host ''
    $toml = New-LabEngineConfig @{
        Root = $EngineRoot; Port = $EnginePort; DcFqdn = $dc.Fqdn; LabDomain = $LabDomain; DomainDn = $dc.DomainDn; BindDn = $applied.BindDn
        Issuer = $endpoints.issuer; ClientId = $clientId; AuthorizationEndpoint = $endpoints.authorization_endpoint
        TokenEndpoint = $endpoints.token_endpoint; JwksUri = $endpoints.jwks_uri; AllowedHosts = $endpoints.allowed_hosts
    }
    $session = New-PSSession -VMName $EngineVM -Credential $cred
    try {
        Invoke-Command -Session $session -ArgumentList (Join-Path $EngineRoot 'messagefoundry.toml'), $toml -ScriptBlock {
            param($Path, $Text)
            [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
        }
        Copy-Item -ToSession $session -Path (Join-Path $Wheelhouse '*') -Destination (Join-Path $EngineRoot 'wheelhouse') -Recurse
        foreach ($f in $CopiedScripts) { Copy-Item -ToSession $session -LiteralPath (Join-Path $PSScriptRoot $f) -Destination (Join-Path $EngineRoot "lab\$f") }
    } finally { Remove-PSSession -Session $session }
    Invoke-Guest $cred $EngineVM 'InstallEngine' @{ Root = $EngineRoot; Python = $GuestPython } | ForEach-Object { Write-Host "  $_" }

    Write-Host ''
    Write-Host "APPLY DONE. Client id: $clientId (the secret was printed above)"
    Write-Host "Next: on $EngineVM, $EngineRoot\lab\README.md, step 4."
}

if ($Mode -eq 'Host') { Invoke-HostAction } else { Invoke-GuestStep $Step }
