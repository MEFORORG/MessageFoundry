# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Adds to the existing Hyper-V lab domain lab.mefor.internal what the BACKLOG #274 lab cells L6a,
  L9 and L18 need (vault docs/security/AD-FEDERATION-LAB-RUNBOOK.md), and installs a separate
  MessageFoundry engine on an existing APP VM. -Undo removes only what this script created.

.DESCRIPTION
  LAB ONLY. NOTHING HERE HAS RUN ON MEFORHV01 YET: it was written without access to the host, so
  every AD FS cmdlet's parameters and output, and every guest step, are unmeasured.

  WHERE IT RUNS. On MEFORHV01, in an elevated console (PowerShell 7 or Windows PowerShell 5.1).
  It reaches the guests only through PowerShell Direct (Invoke-Command -VMName), never over the
  network, and it never changes a VM's state, switch, disk or checkpoints:
    DC01    the AD cmdlets (users, groups, the bind account, the UPN suffix)
    ADFS01  the AD FS cmdlets, on the farm's primary node; the run reads the farm first and stops
            if -AdfsVm is not the primary, naming the node to pass instead
    APP01   the engine, in its own folder, on the port you choose; nothing else installed there
            is touched
  Each guest call first checks, inside the guest, that the computer name is the one expected and
  that the Hyper-V data-exchange values VirtualMachineName and PhysicalHostName name that VM on
  MEFORHV01, as scripts/research/dpapi-reboot-spike/dpapi_reboot_spike.ps1 does.

  WHAT IT ADDS, each marked so -Undo can find it, and only where it is absent:
    DC01    OU MEFOR-FEDLAB-274 holding users jdoe, asmith, psmith (smartcard required),
            l18attacker (UPN administrator@foreign.example) and svc-fedlab-bind (the engine's
            directory bind account); groups mefor-ops and mefor-admins, reused if they exist;
            the forest UPN suffix foreign.example. Marker: the Description starts with
            MEFOR-FEDLAB-274. The suffix cannot carry one, so the OU's Description records that
            this script added it.
    ADFS01  application group MEFOR-FEDLAB-274: a confidential Server Application with redirect
            URI https://localhost:<EnginePort>/ui/oidc/callback, and a Web API (identifier = the
            client id) whose rules issue preferred_username from the UPN and pass amr through.
            The client secret is printed once on this console and written nowhere.
    APP01   C:\mefor-274lab (marker file .mefor-fedlab-274) holding Python, a venv with the
            engine, the service config and start-engine.ps1; the AD FS service certificate's root
            in LocalMachine\Root, only if absent, with FriendlyName MEFOR-FEDLAB-274.
  Where an object already exists without the marker it is reported as EXISTS and left alone. The
  one write to something pre-existing is membership: when mefor-ops or mefor-admins already exists,
  this script's own new users are added to it, and -Undo reverses that by deleting those users.

  NO WINDOWS SERVICE. The engine runs in a console window the owner starts on APP01
  (start-engine.ps1), which asks for the bind password and the client secret and keeps them in that
  process only. A service would need both stored on disk. The existing engine on APP01 (service
  MessageFoundry, its cluster role, its folders and port) is only read and reported, never changed.

  NAMES, NOT ADDRESSES. The host cannot resolve lab names and needs none: every guest call goes by
  VM name. The engine VM must resolve the federation service name to an AD FS node that answers;
  -Plan reports that. Only -AdfsAddressForHostsFile adds a marked hosts-file line there.

  PASSWORDS. Read-Host -AsSecureString in this console, never a parameter, a file or the output.

.PARAMETER Plan
  Reads the guests and prints every change it would make. Changes nothing.

.PARAMETER Undo
  Removes what an earlier run created, found by its marker. With -Plan, prints what it would remove.

.EXAMPLE
  .\Set-FederationLab.ps1 -Plan -EnginePort 8775 -AdminUser MEFORLAB\Administrator
#>
[CmdletBinding()]
param(
    [switch]$Plan,
    [switch]$Undo,
    [Parameter(Mandatory)][ValidateRange(1024, 65535)][int]$EnginePort,
    # A domain administrator, as DOMAIN\name or name@domain, e.g. MEFORLAB\Administrator.
    [Parameter(Mandatory)][ValidatePattern('^([A-Za-z0-9-]{1,15}\\)?[A-Za-z0-9._-]{1,64}(@[A-Za-z0-9.-]{1,253})?\z')][string]$AdminUser,
    # Only with this address does the setup add one marked hosts-file line on the engine VM that
    # points the federation service name at an AD FS node that answers. -Undo removes that line.
    [ValidatePattern('^[0-9.]{7,15}\z')][string]$AdfsAddressForHostsFile = '',
    [ValidateSet('All', 'Directory', 'Adfs', 'Engine')][string]$Part = 'All',
    [ValidatePattern('^[A-Za-z0-9-]{1,15}\z')][string]$DcVm = 'DC01',
    [ValidatePattern('^[A-Za-z0-9-]{1,15}\z')][string]$AdfsVm = 'ADFS01',
    [ValidatePattern('^[A-Za-z0-9-]{1,15}\z')][string]$EngineVm = 'APP01',
    [string]$LabDomain = 'lab.mefor.internal',
    # Host paths, used by the Engine part: a folder of wheels holding the engine, the web console and
    # every dependency for Windows x64 / CPython 3.14, and the python.org 3.14 x64 installer.
    [string]$Wheelhouse = '',
    [string]$PythonInstaller = '',
    [string[]]$Packages = @('messagefoundry', 'messagefoundry-webconsole')
)

if ([Environment]::MachineName -ne 'MEFORHV01') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } }

$ErrorActionPreference = 'Stop'
$HostName = 'MEFORHV01'
$Marker = 'MEFOR-FEDLAB-274'
$EngineRoot = 'C:\mefor-274lab'
$ForeignSuffix = 'foreign.example'
$CallSeconds = 1800

# ------------------------------------------------------------------ pure helpers (tested)

function Get-RedirectUri([int]$Port) {
    "https://localhost:$Port/ui/oidc/callback"
}

function Get-AdfsEndpoints([string]$ServiceHost) {
    # AD FS's OIDC endpoints under its federation service name (AD FS 2016 and later).
    $h = $ServiceHost.Trim().TrimEnd('.').ToLowerInvariant()
    if ($h -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z') { throw "STOP     '$ServiceHost' is not a host name; nothing ran" }
    [ordered]@{
        Host          = $h
        Issuer        = "https://$h/adfs"
        Authorization = "https://$h/adfs/oauth2/authorize/"
        Token         = "https://$h/adfs/oauth2/token/"
        Jwks          = "https://$h/adfs/discovery/keys"
    }
}

function Get-AdfsPrimaryVerdict($Farm, [string]$Asked) {
    # $Farm: Role and PrimaryComputerName as Get-AdfsSyncProperties reports them on the asked node.
    # Returns '' when the asked node may take configuration, else the STOP line. A SQL-backed farm
    # has no primary, and on one measured farm Get-AdfsSyncProperties returned nothing, so an empty
    # role reads as a node that may write; a WID farm names its role.
    $role = [string]$Farm.Role
    if ($role -eq '' -or $role -eq 'PrimaryComputer') { return '' }
    if ($role -eq 'SecondaryComputer') {
        $primary = ([string]$Farm.PrimaryComputerName).Split('.')[0]
        if (-not $primary) { return "STOP     $Asked is a secondary AD FS node and names no primary; nothing changed" }
        return "STOP     $Asked is a secondary AD FS node; its primary is $primary. Run again with -AdfsVm $primary; nothing changed"
    }
    "STOP     $Asked reports AD FS sync role '$role', neither PrimaryComputer nor SecondaryComputer; nothing changed"
}

function ConvertFrom-AdfsDiscovery($Doc, [string]$ServiceHost) {
    # The OIDC endpoints from AD FS's own /adfs/.well-known/openid-configuration, checked against
    # the federation service name: all https, all on that host. Returns the endpoint map, or throws a
    # STOP line naming what did not match.
    $expect = Get-AdfsEndpoints $ServiceHost
    $map = [ordered]@{ Host = $expect.Host; Issuer = [string]$Doc.issuer; Authorization = [string]$Doc.authorization_endpoint; Token = [string]$Doc.token_endpoint; Jwks = [string]$Doc.jwks_uri }
    foreach ($k in @('Issuer', 'Authorization', 'Token', 'Jwks')) {
        $u = $null
        if (-not [Uri]::TryCreate($map[$k], [UriKind]::Absolute, [ref]$u) -or $u.Scheme -ne 'https' -or $u.Host.ToLowerInvariant() -ne $expect.Host) {
            throw "STOP     the AD FS discovery document's $k '$($map[$k])' is not https on $($expect.Host); nothing changed"
        }
    }
    $map
}

function ConvertTo-TomlString([string]$Value) {
    '"' + $Value.Replace('\', '\\').Replace('"', '\"') + '"'
}

function ConvertTo-TomlList([string[]]$Values) {
    '[' + ((@($Values) | ForEach-Object { ConvertTo-TomlString $_ }) -join ', ') + ']'
}

function ConvertTo-LabConnectionsToml([string]$OutboxDir) {
    # The engine refuses a graph with no connection at all, and the lab needs none, so its config
    # declares one file outbound that nothing routes to.
    @(
        '# LAB ONLY: BACKLOG #274 federation lab. The engine refuses an empty graph; nothing routes here.',
        '[[outbound]]',
        'name = "OB_FEDLAB_UNUSED"',
        'transport = "file"',
        '  [outbound.settings]',
        "  directory = $(ConvertTo-TomlString $OutboxDir)"
    ) -join "`n"
}

function ConvertTo-LabServiceToml($S) {
    # The engine's service config for the lab. Key names are StoreSettings, ApiSettings,
    # SecuritySettings and AuthSettings fields in messagefoundry/config/settings.py;
    # tests/test_federation_lab_scripts.py checks them against those models. No secret is here:
    # MEFOR_AUTH_AD_BIND_PASSWORD and MEFOR_AUTH_OIDC_CLIENT_SECRET come from the environment
    # start-engine.ps1 sets.
    $e = $S.Endpoints
    $lines = @(
        '# LAB ONLY: BACKLOG #274 federation lab cells, made by Set-FederationLab.ps1. Not a deployment template.',
        '[store]',
        "path = $(ConvertTo-TomlString $S.StorePath)",
        '# provision-admin mints the store key for the account that runs it; serve, run by that same',
        '# account from start-engine.ps1, opens it.',
        'key_provider = "host"',
        '',
        '[api]',
        "port = $([int]$S.Port)",
        '',
        '[security]',
        "web_console_public_address = $(ConvertTo-TomlString ('https://localhost:' + [int]$S.Port))",
        '',
        '[auth]',
        'ad_enabled = true',
        "ad_server = $(ConvertTo-TomlString ('ldaps://' + $S.DcFqdn + ':636'))",
        "ad_domain = $(ConvertTo-TomlString $S.Domain)",
        "ad_user_search_base = $(ConvertTo-TomlString $S.DomainDn)",
        "ad_group_search_base = $(ConvertTo-TomlString $S.DomainDn)",
        "ad_bind_dn = $(ConvertTo-TomlString $S.BindDn)",
        'oidc_enabled = true',
        "oidc_issuer = $(ConvertTo-TomlString $e.Issuer)",
        "oidc_client_id = $(ConvertTo-TomlString $S.ClientId)",
        "oidc_authorization_endpoint = $(ConvertTo-TomlString $e.Authorization)",
        "oidc_token_endpoint = $(ConvertTo-TomlString $e.Token)",
        "oidc_jwks_uri = $(ConvertTo-TomlString $e.Jwks)",
        "oidc_allowed_endpoints = $(ConvertTo-TomlList @($e.Host))",
        '# allatclaims asks AD FS to put the Web API rules'' claims (amr, preferred_username) in the id_token.',
        "oidc_scopes = $(ConvertTo-TomlList @('openid', 'profile', 'allatclaims'))",
        "oidc_allowed_username_domains = $(ConvertTo-TomlList @($S.Domain))",
        '# LAB ONLY: this lab has no second factor, so the MFA gate is pointed at the value AD FS',
        '# sends for a password sign-in. Set it back to ["mfa"] before cell L11.',
        "oidc_mfa_amr_values = $(ConvertTo-TomlList @($S.AmrAsMfa))"
    )
    ($lines -join "`n") + "`n"
}

# ------------------------------------------------------------------ guest plumbing

# Prepended to every guest block. Windows PowerShell 5.1 syntax: PowerShell Direct opens 5.1.
$GuestPrelude = @'
param($Expect, $P)
if ([Environment]::MachineName -ne $Expect.Computer) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on $($Expect.Computer), but this is $([Environment]::MachineName); nothing ran" } }
$kvp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
$vmSeen = ''; $hostSeen = ''
if ($kvp) { $vmSeen = [string]$kvp.VirtualMachineName; $hostSeen = [string]$kvp.PhysicalHostName }
if ($vmSeen -ne $Expect.Vm -or $hostSeen -ne $Expect.HostName) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run inside the Hyper-V VM $($Expect.Vm) on $($Expect.HostName), but this machine ($([Environment]::MachineName)) reports VM '$vmSeen' on host '$hostSeen'; nothing ran" } }
$ErrorActionPreference = 'Stop'
function Change([string]$Text, [scriptblock]$Do) {
    if ($P.Plan) { "PLAN     $Text" } else { $null = & $Do; "DONE     $Text" }
}
function Exists([string]$Text) { "EXISTS   $Text (left alone)" }
# Only an object whose Description starts with the marker is this script's to remove.
function Test-Marked([string]$Description) { [bool]($Description -and $Description.StartsWith($P.Marker, [StringComparison]::Ordinal)) }
'@

function Invoke-LabGuest([string]$Vm, $Credential, [string]$What, [string]$Body, [hashtable]$P) {
    # A background job with a timeout, so a guest that stops answering cannot hold the console.
    # Start-Job, not Start-ThreadJob: Windows PowerShell 5.1 has no thread jobs.
    $text = $GuestPrelude + "`n" + $Body
    $expect = @{ Computer = $Vm; Vm = $Vm; HostName = $HostName }
    $job = Start-Job -ArgumentList $Vm, $Credential, $text, $expect, $P -ScriptBlock {
        param($v, $c, $t, $e, $p)
        Invoke-Command -VMName $v -Credential $c -ScriptBlock ([scriptblock]::Create($t)) -ArgumentList $e, $p -ErrorAction Stop
    }
    $done = Wait-Job -Job $job -Timeout $CallSeconds
    if (-not $done) {
        # Left running, not stopped: Stop-Job waits on a guest that may never answer
        # (dpapi_reboot_spike.ps1, Invoke-GuestCall).
        throw "STOP     $What on $Vm did not finish within $CallSeconds s; its job is left running; check $Vm by hand before running again"
    }
    $errs = $null
    $out = Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable errs
    $state = [string]$job.State; $reason = $job.ChildJobs | ForEach-Object { $_.JobStateInfo.Reason } | Where-Object { $_ } | Select-Object -First 1
    Remove-Job -Job $job -Force
    if (-not $errs -and $state -ne 'Completed') {
        Write-Lines $out
        throw "STOP     $What on $Vm ended $state with no error record ($reason) (the lines above are what it did first)"
    }
    if ($errs) {
        # What the step already did, before the error, so a failed run does not hide its changes.
        Write-Lines $out
        throw "STOP     $What on ${Vm}: $($errs[0].Exception.Message) (the lines above are what it did first)"
    }
    $out
}

function Write-Lines($Out) {
    foreach ($o in @($Out)) { if ($o -is [string]) { Write-Host $o } }
}

function Read-Secret([string]$Prompt) {
    $s = Read-Host -AsSecureString $Prompt
    if (-not $s -or $s.Length -eq 0) { throw "STOP     nothing was entered for: $Prompt; nothing changed" }
    $s
}

# ------------------------------------------------------------------ guest bodies

$ReadDirectory = @'
Import-Module ActiveDirectory
$d = Get-ADDomain
[pscustomobject]@{ DomainDn = $d.DistinguishedName; DnsRoot = $d.DNSRoot; DcFqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName.ToLowerInvariant() }
'@

$DirectoryBody = @'
Import-Module ActiveDirectory
$marker = $P.Marker
$d = Get-ADDomain
$ou = "OU=$marker,$($d.DistinguishedName)"
$upn = $d.DNSRoot
function Find-User([string]$Sam) { Get-ADUser -Filter "SamAccountName -eq '$Sam'" -Properties Description }
function Find-Group([string]$Name) { Get-ADGroup -Filter "Name -eq '$Name'" -Properties Description }
$markedFilter = "Description -like '$marker*'"

$o = Get-ADOrganizationalUnit -Filter "Name -eq '$marker'" -SearchBase $d.DistinguishedName -SearchScope OneLevel -Properties Description
if ($P.Undo) {
    foreach ($u in @(Get-ADUser -Filter $markedFilter -Properties Description | Where-Object { Test-Marked $_.Description })) {
        Change "delete user $($u.SamAccountName)" { Remove-ADUser -Identity $u -Confirm:$false }
    }
    foreach ($g in @(Get-ADGroup -Filter $markedFilter -Properties Description | Where-Object { Test-Marked $_.Description })) {
        Change "delete group $($g.Name)" { Remove-ADGroup -Identity $g -Confirm:$false }
    }
    if ($o -and (Test-Marked $o.Description)) {
        # Our OU's Description records the forest change that cannot carry a marker of its own.
        if ([string]$o.Description -match 'upn-suffix-added=([A-Za-z0-9.-]+)') {
            $sfx = $Matches[1]
            if (@((Get-ADForest).UPNSuffixes) -contains $sfx) {
                Change "remove the UPN suffix $sfx this script added" { Set-ADForest -Identity $d.Forest -UPNSuffixes @{ Remove = $sfx } }
            } else { "ABSENT   UPN suffix $sfx" }
        }
        $left = @(Get-ADObject -SearchBase $o.DistinguishedName -SearchScope OneLevel -Filter * -Properties Description | Where-Object { -not (Test-Marked ([string]$_.Description)) })
        if ($left.Count) { "HELD     OU $($o.DistinguishedName) still holds $($left.Count) object(s) this script did not make; it is left in place" }
        else {
            Change "delete OU $($o.DistinguishedName)" {
                Set-ADOrganizationalUnit -Identity $o -ProtectedFromAccidentalDeletion $false
                Remove-ADOrganizationalUnit -Identity $o -Confirm:$false
            }
        }
    }
    return
}

if ($o -and -not (Test-Marked $o.Description)) { throw "STOP     an OU named $marker exists without this script's marker; nothing changed" }
if ($o) { Exists "OU $ou" }
else { Change "create OU $ou" { New-ADOrganizationalUnit -Name $marker -Path $d.DistinguishedName -Description "$marker lab OU; -Undo removes it" -ProtectedFromAccidentalDeletion $false } }

$forest = Get-ADForest
if (@($forest.UPNSuffixes) -contains $P.ForeignSuffix) { Exists "forest UPN suffix $($P.ForeignSuffix)" }
else {
    # Recorded on our own OU in the same step, so a later failure in this run cannot lose it.
    Change "add the forest UPN suffix $($P.ForeignSuffix), recorded on OU $ou for -Undo" {
        $mine = Get-ADOrganizationalUnit -Identity $ou -Properties Description
        Set-ADOrganizationalUnit -Identity $ou -Description ([string]$mine.Description + "; upn-suffix-added=$($P.ForeignSuffix)")
        Set-ADForest -Identity $forest -UPNSuffixes @{ Add = $P.ForeignSuffix }
    }
}

$users = @(
    @{ Sam = 'jdoe'; Upn = "jdoe@$upn"; Smartcard = $false; Pw = 'User' },
    @{ Sam = 'asmith'; Upn = "asmith@$upn"; Smartcard = $false; Pw = 'User' },
    @{ Sam = 'psmith'; Upn = "psmith@$upn"; Smartcard = $true; Pw = 'User' },
    @{ Sam = 'svc-fedlab-bind'; Upn = "svc-fedlab-bind@$upn"; Smartcard = $false; Pw = 'Bind' },
    @{ Sam = 'l18attacker'; Upn = "administrator@$($P.ForeignSuffix)"; Smartcard = $false; Pw = 'User' }
)
foreach ($u in $users) {
    $found = Find-User $u.Sam
    if ($found) { Exists "user $($u.Sam)"; continue }
    $desc = "$marker lab account; -Undo removes it"
    $sc = ''
    if ($u.Smartcard) { $sc = ', smartcard required' }
    Change "create user $($u.Sam) ($($u.Upn)$sc)" {
        $pw = $P.UserPassword
        if ($u.Pw -eq 'Bind') { $pw = $P.BindPassword }
        New-ADUser -Name $u.Sam -SamAccountName $u.Sam -UserPrincipalName $u.Upn -Path $ou -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true -SmartcardLogonRequired $u.Smartcard -Description $desc
    }
}

$members = @{ 'mefor-admins' = @('jdoe', 'psmith'); 'mefor-ops' = @('asmith') }
foreach ($name in @('mefor-admins', 'mefor-ops')) {
    $g = Find-Group $name
    if ($g) { Exists "group $name" }
    else { Change "create group $name" { New-ADGroup -Name $name -GroupScope Global -GroupCategory Security -Path $ou -Description "$marker lab group; -Undo removes it" } }
    foreach ($m in $members[$name]) {
        $u = Find-User $m
        if ($u -and -not (Test-Marked $u.Description)) { "SKIP     $m is not this script's account, so it is not added to $name"; continue }
        $isMember = $false
        if ($u -and $g) { $isMember = [bool](Get-ADGroupMember -Identity $g | Where-Object { $_.SamAccountName -eq $m }) }
        if ($isMember) { Exists "$m in $name"; continue }
        $note = ''
        if ($g -and -not (Test-Marked $g.Description)) { $note = ' (a group that already existed; -Undo deleting the user removes the membership)' }
        Change "add $m to $name$note" { Add-ADGroupMember -Identity $name -Members $m }
    }
}
'@

$AdfsFarmBody = @'
Import-Module ADFS
$sync = Get-AdfsSyncProperties
$props = Get-AdfsProperties
$farm = $null
try { $farm = Get-AdfsFarmInformation } catch { $farm = $null }
$nodes = ''
$behavior = ''
if ($farm) { $nodes = (@($farm.FarmNodes) | ForEach-Object { [string]$_ }) -join ', '; $behavior = [string]$farm.CurrentFarmBehavior }
$discovery = $null; $discoveryError = ''
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $discovery = Invoke-RestMethod -UseBasicParsing -Uri ("https://" + $props.HostName + "/adfs/.well-known/openid-configuration")
} catch { $discoveryError = $_.Exception.Message }
$svc = Get-AdfsCertificate -CertificateType Service-Communications | Select-Object -First 1
$rootB64 = ''; $rootThumb = ''; $chainOk = $false
if ($svc -and $svc.Certificate) {
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chainOk = $chain.Build($svc.Certificate)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $rootB64 = [Convert]::ToBase64String($root.RawData); $rootThumb = $root.Thumbprint
}
# This script's client, when an earlier run made it, so -Part Engine can run on its own.
$mine = @(Get-AdfsServerApplication | Where-Object { $_.ApplicationGroupIdentifier -eq $P.Marker })
$clientId = ''; $redirects = ''
if ($mine.Count -eq 1) { $clientId = [string]$mine[0].Identifier; $redirects = (@($mine[0].RedirectUri) -join ' ') }
[pscustomobject]@{
    ClientId = $clientId; RedirectUris = $redirects
    Role = [string]$sync.Role; PrimaryComputerName = [string]$sync.PrimaryComputerName
    HostName = [string]$props.HostName; Nodes = $nodes; FarmBehavior = $behavior
    RootB64 = $rootB64; RootThumbprint = $rootThumb; ChainBuiltOnAdfs = $chainOk
    Discovery = $discovery; DiscoveryError = $discoveryError
    OsCaption = (Get-CimInstance Win32_OperatingSystem).Caption
}
'@

$AdfsAppBody = @'
Import-Module ADFS
$marker = $P.Marker
$group = Get-AdfsApplicationGroup -ApplicationGroupIdentifier $marker -ErrorAction SilentlyContinue
if ($P.Undo) {
    if (-not $group) { "ABSENT   application group $marker"; return }
    if (-not (Test-Marked ([string]$group.Description))) { Exists "application group $marker without the marker"; return }
    Change "remove application group $marker, its Server Application and Web API" { Remove-AdfsApplicationGroup -TargetApplicationGroupIdentifier $marker }
    return
}
if ($group) {
    $server = @(Get-AdfsServerApplication | Where-Object { $_.ApplicationGroupIdentifier -eq $marker })
    if ($server.Count -ne 1) { throw "STOP     application group $marker holds $($server.Count) Server Applications, not 1; nothing changed" }
    $api = @(Get-AdfsWebApiApplication | Where-Object { $_.ApplicationGroupIdentifier -eq $marker })
    if (-not (Test-Marked ([string]$group.Description)) -or $api.Count -ne 1) { throw "STOP     application group $marker is not this script's complete client (marker, one Web API); if it is this script's, run -Undo -Part Adfs and this again; nothing changed" }
    if (@($server[0].RedirectUri) -notcontains $P.RedirectUri) { throw "STOP     application group $marker is registered for '$(@($server[0].RedirectUri) -join ' ')', not $($P.RedirectUri); run -Undo -Part Adfs, then this again with the port you want; nothing changed" }
    Exists "application group $marker (client id $($server[0].Identifier); its secret was shown when it was made; for a new one run -Undo -Part Adfs, then this again)"
    [pscustomobject]@{ ClientId = [string]$server[0].Identifier; ClientSecret = '' }
    return
}
$clientId = [guid]::NewGuid().ToString()
$rules = @"
@RuleName = "$marker preferred_username from the UPN"
c:[Type == "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname", Issuer == "AD AUTHORITY"] => issue(store = "Active Directory", types = ("preferred_username"), query = ";userPrincipalName;{0}", param = c.Value);
@RuleName = "$marker amr pass-through"
c:[Type == "http://schemas.microsoft.com/claims/authnmethodsreferences"] => issue(Type = "amr", Value = c.Value);
@RuleName = "$marker amr as a list"
=> issue(Type = "amr", Value = "mefor-lab-list");
"@
# The last rule is LAB ONLY: AD FS writes a single-valued claim as a bare string, and the engine
# reads an amr that is not a list as empty, so a second constant value forces a JSON array.
# Unmeasured on this farm; the engine never accepts mefor-lab-list as MFA.
Change "create application group $marker" { New-AdfsApplicationGroup -Name $marker -ApplicationGroupIdentifier $marker -Description "$marker lab OIDC client; -Undo removes it" }
# Not through Change: the generated secret has to come back out of this step.
$secret = ''
$what = "add Server Application (confidential client, redirect URI $($P.RedirectUri))"
if ($P.Plan) { "PLAN     $what" }
else {
    $app = Add-AdfsServerApplication -Name "$marker server" -ApplicationGroupIdentifier $marker -Identifier $clientId -RedirectUri $P.RedirectUri -GenerateClientSecret -PassThru
    $secret = [string]$app.ClientSecret
    "DONE     $what"
    if (-not $secret) {
        Remove-AdfsApplicationGroup -TargetApplicationGroupIdentifier $marker
        throw "STOP     AD FS made the Server Application but returned no client secret, so the group was removed again; read Add-AdfsServerApplication's output on $env:COMPUTERNAME by hand"
    }
}
# A failure after the secret was made removes the whole group again, so no half-made client with
# a secret nobody saw is left behind for a re-run to report as EXISTS.
try {
    Change "add Web API (identifier = client id) with the preferred_username and amr rules" {
        Add-AdfsWebApiApplication -Name "$marker api" -ApplicationGroupIdentifier $marker -Identifier $clientId -IssuanceTransformRules $rules -AccessControlPolicyName 'Permit everyone'
    }
    Change "grant the client openid, profile and allatclaims on the Web API" {
        Grant-AdfsApplicationPermission -ClientRoleIdentifier $clientId -ServerRoleIdentifier $clientId -ScopeNames @('openid', 'profile', 'allatclaims')
    }
} catch {
    $why = $_.Exception.Message
    if (-not $P.Plan) { Remove-AdfsApplicationGroup -TargetApplicationGroupIdentifier $marker; "UNDONE   application group $marker removed again after the failure below" }
    throw "STOP     the AD FS client setup failed: $why"
}
if (-not $P.Plan) { [pscustomobject]@{ ClientId = $clientId; ClientSecret = $secret } }
'@

$EngineReadBody = @'
# Three readings, because one alone can pass falsely: on APP01 the existing engine's port
# answered while Get-NetTCPConnection listed no listener (a portproxy or a cluster address can do that).
$listen = @(Get-NetTCPConnection -State Listen -LocalPort $P.Port -ErrorAction SilentlyContinue)
$owner = ''
if ($listen.Count) { $owner = (@($listen | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }) | Select-Object -Unique) -join ', ' }
$proxyLines = @(& netsh.exe interface portproxy show all 2>&1 | ForEach-Object { [string]$_ })
$proxied = [bool]@($proxyLines | Where-Object { $_ -match ('\s' + $P.Port + '\s') }).Count
$answers = $false
foreach ($h in @('127.0.0.1', '::1')) {
    $c = New-Object System.Net.Sockets.TcpClient
    try { $a = $c.BeginConnect($h, $P.Port, $null, $null); if ($a.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) { $answers = $true } }
    catch { } finally { $c.Close() }
}
if ($proxied) { $owner = ($owner + ' portproxy').Trim() }
if ($answers) { $owner = ($owner + ' answers-on-localhost').Trim() }
$probe = 'LDAPS not tried'
if ($P.DcFqdn) {
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $tcp.Connect($P.DcFqdn, 636)
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false)
        $ssl.AuthenticateAsClient($P.DcFqdn)
        $probe = "LDAPS handshake to $($P.DcFqdn):636 verified"
        $ssl.Dispose(); $tcp.Dispose()
    } catch { $probe = "LDAPS to $($P.DcFqdn):636 failed: $($_.Exception.Message)" }
}
# The engine reaches AD FS by its federation service name, which must resolve here to a node that answers.
$fsProbe = 'not tried'
if ($P.FsHost) {
    try {
        $addrs = @([System.Net.Dns]::GetHostAddresses($P.FsHost) | ForEach-Object { $_.IPAddressToString })
        $c = New-Object System.Net.Sockets.TcpClient
        $ok = $false
        try { $a = $c.BeginConnect($P.FsHost, 443, $null, $null); $ok = ($a.AsyncWaitHandle.WaitOne(5000) -and $c.Connected) } catch { } finally { $c.Close() }
        $fsProbe = "$($P.FsHost) resolves to $($addrs -join ' '); 443 answers: $ok"
    } catch { $fsProbe = "$($P.FsHost) does not resolve here: $($_.Exception.Message)" }
}
# The existing engine and its cluster are read, never changed.
$existing = Get-Service -Name 'MessageFoundry' -ErrorAction SilentlyContinue
$svcText = 'no service named MessageFoundry'
if ($existing) { $svcText = "service MessageFoundry is $($existing.Status)" }
$clusterText = 'no failover-cluster cmdlets on this VM'
if (Get-Command Get-ClusterGroup -ErrorAction SilentlyContinue) {
    try { $clusterText = (@(Get-ClusterGroup | ForEach-Object { "$($_.Name) on $($_.OwnerNode) ($($_.State))" }) -join '; ') }
    catch { $clusterText = "cluster read failed: $($_.Exception.Message)" }
}
$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
[pscustomobject]@{
    FsProbe = $fsProbe; ExistingEngine = $svcText; Cluster = $clusterText
    HostsLineOurs = [bool]@(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue | Where-Object { $_ -match ('#\s*' + [regex]::Escape($P.Marker) + '\s*$') }).Count
    PortInUse = ([bool]$listen.Count -or $proxied -or $answers); PortOwner = $owner
    PortProxy = ($proxyLines -join ' | ')
    FolderExists = [bool](Test-Path -LiteralPath $P.Root)
    FolderIsOurs = [bool](Test-Path -LiteralPath (Join-Path $P.Root $P.MarkerFile))
    Domain = (Get-CimInstance Win32_ComputerSystem).Domain
    Ldaps = $probe
}
'@

$EngineFolderBody = @'
$markerFile = Join-Path $P.Root $P.MarkerFile
if ((Test-Path -LiteralPath $P.Root) -and -not (Test-Path -LiteralPath $markerFile)) { throw "STOP     $($P.Root) exists without this script's marker file; nothing changed" }
if (Test-Path -LiteralPath $markerFile) { Exists $P.Root }
else {
    Change "create $($P.Root) and its marker file" {
        $null = New-Item -ItemType Directory -Force -Path $P.Root
        # The engine refuses a config folder a broad group may write to, and C:\ grants Users that,
        # so the folder takes Administrators and SYSTEM only, with no inherited entries.
        & icacls.exe $P.Root /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE on $($P.Root)" }
        Set-Content -LiteralPath $markerFile -Value "$($P.Marker): made by Set-FederationLab.ps1; -Undo removes this folder" -Encoding ASCII
    }
}
Change "create $($P.Stage)\wheelhouse" { New-Item -ItemType Directory -Force -Path (Join-Path $P.Stage 'wheelhouse') }
'@

$EngineBody = @'
$root = $P.Root
$markerFile = Join-Path $root $P.MarkerFile
if ($P.Undo) {
    if (-not (Test-Path -LiteralPath $markerFile)) {
        if (Test-Path -LiteralPath $root) { Exists "$root without the marker file" } else { "ABSENT   $root" }
    } else {
        $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) })
        foreach ($pr in $procs) { Change "stop $($pr.ProcessName) (pid $($pr.Id)) running from $root" { Stop-Process -Id $pr.Id -Force } }
        # The installer the setup copied in uninstalls the Python it installed.
        $py = Join-Path $root 'python\python.exe'
        $inst = @(Get-ChildItem -LiteralPath (Join-Path $root 'stage') -Filter 'python-*.exe' -File -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ((Test-Path -LiteralPath $py) -and $inst) {
            Change "uninstall the Python this script installed into $root\python" { Start-Process -FilePath $inst.FullName -ArgumentList '/uninstall', '/quiet' -Wait }
        } elseif (Test-Path -LiteralPath $py) { "HELD     Python in $root\python, with no installer in $root\stage to uninstall it" }
        if (-not $P.Plan -and (Test-Path -LiteralPath $py)) { "HELD     $root is kept while its Python is installed; uninstall it in Apps, then run -Undo again" }
        else { Change "delete $root" { Remove-Item -LiteralPath $root -Recurse -Force } }
    }
    foreach ($c in @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.FriendlyName -eq $P.Marker })) {
        Change "remove $($c.Subject) ($($c.Thumbprint)) from LocalMachine\Root" { Remove-Item -LiteralPath ("Cert:\LocalMachine\Root\" + $c.Thumbprint) }
    }
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $hostsAll = @(Get-Content -LiteralPath $hostsFile)
    $hostsKeep = @($hostsAll | Where-Object { $_ -notmatch ('#\s*' + [regex]::Escape($P.Marker) + '\s*$') })
    if ($hostsKeep.Count -ne $hostsAll.Count) { Change "remove the hosts-file line this script added" { Set-Content -LiteralPath $hostsFile -Value $hostsKeep -Encoding ASCII } }
    return
}

# $EngineFolderBody made $root and its marker file before the copy; a plan run lists that there.

if ($P.HostsLine) {
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $have = @(Get-Content -LiteralPath $hostsFile | Where-Object { $_ -match ('#\s*' + [regex]::Escape($P.Marker) + '\s*$') })
    if ($have.Count -and $have[0].Trim() -ne $P.HostsLine) { throw "STOP     the hosts file already holds this script's line '$($have[0])', not '$($P.HostsLine)'; run -Undo -Part Engine first; nothing more changed" }
    if ($have.Count) { Exists "the hosts-file line this script added ($($have[0]))" }
    else {
        Change "add the hosts-file line '$($P.HostsLine)'" {
            # On its own line even when the file does not end with a line break.
            $raw = [IO.File]::ReadAllText($hostsFile)
            $lead = ''
            if ($raw.Length -and -not $raw.EndsWith("`n")) { $lead = "`r`n" }
            [IO.File]::AppendAllText($hostsFile, $lead + $P.HostsLine + "`r`n", [Text.Encoding]::ASCII)
        }
    }
}

if (Test-Path -LiteralPath ("Cert:\LocalMachine\Root\" + $P.RootThumbprint)) { Exists "AD FS root $($P.RootThumbprint) in LocalMachine\Root" }
else {
    Change "trust the AD FS service certificate's root $($P.RootThumbprint) in LocalMachine\Root (FriendlyName $($P.Marker))" {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,[Convert]::FromBase64String($P.RootB64))
        $cert.FriendlyName = $P.Marker
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $store.Open('ReadWrite'); $store.Add($cert); $store.Close()
    }
}

$py = Join-Path $root 'python\python.exe'
if (Test-Path -LiteralPath $py) { Exists "$py" }
else {
    Change "install Python for this lab only into $root\python (no PATH change, no launcher, no file associations)" {
        $args2 = @('/quiet', 'InstallAllUsers=0', "TargetDir=$root\python", 'PrependPath=0', 'Include_launcher=0', 'Shortcuts=0', 'AssociateFiles=0', 'Include_test=0')
        $proc = Start-Process -FilePath $P.InstallerInGuest -ArgumentList $args2 -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "the Python installer exited $($proc.ExitCode)" }
    }
}
$venvPy = Join-Path $root 'venv\Scripts\python.exe'
if (Test-Path -LiteralPath $venvPy) { Exists "$root\venv" }
# Continue, not Stop, around native commands: Windows PowerShell 5.1 turns any line they write to
# stderr, such as a pip warning, into an error record. The exit code is the test.
else { Change "create $root\venv" { $ErrorActionPreference = 'Continue'; & $py -m venv (Join-Path $root 'venv') 2>&1 | ForEach-Object { [string]$_ }; if ($LASTEXITCODE) { throw "venv exited $LASTEXITCODE" } } }
Change "install $($P.Packages -join ', ') from the wheelhouse, offline" {
    $ErrorActionPreference = 'Continue'
    & $venvPy -m pip install --upgrade --no-index --find-links $P.WheelhouseInGuest @($P.Packages) 2>&1 | ForEach-Object { [string]$_ }
    if ($LASTEXITCODE) { throw "pip exited $LASTEXITCODE" }
}
Change "write $root\messagefoundry.toml, $root\config\connections.toml and start-engine.ps1 (no secret in any)" {
    $null = New-Item -ItemType Directory -Force -Path (Join-Path $root 'config'), (Join-Path $root 'data\outbox')
    Set-Content -LiteralPath (Join-Path $root 'messagefoundry.toml') -Value $P.Toml -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $root 'config\connections.toml') -Value $P.Connections -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $root 'start-engine.ps1') -Value $P.StartScript -Encoding ASCII
}
'@

# Written into the guest. It holds no secret: it asks for both at the console and keeps them in
# this process's environment only.
$StartEngineScript = @'
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
# LAB ONLY (BACKLOG #274). Runs the lab engine's commands in this window with the two secrets its
# config needs, which it asks for and keeps in this process only. Made by Set-FederationLab.ps1.
#   -Mode Serve            start the engine (Ctrl+C stops it)
#   -Mode ProvisionAdmin   create its first local administrator (before the first Serve)
#   -Mode Verify           messagefoundry verify --section federation, to -ReportJson
param(
    [ValidateSet('Serve', 'ProvisionAdmin', 'Verify')][string]$Mode = 'Serve',
    [string]$ReportJson = ''
)
if ([Environment]::MachineName -ne '__ENGINEVM__') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on __ENGINEVM__, but this is $([Environment]::MachineName); nothing ran" } }
$root = Split-Path -Parent $PSCommandPath
$mf = Join-Path $root 'venv\Scripts\messagefoundry.exe'
$cfg = Join-Path $root 'messagefoundry.toml'
$bind = Read-Host -AsSecureString 'Password of the directory bind account svc-fedlab-bind'
$secret = Read-Host -AsSecureString 'AD FS client secret (shown once by Set-FederationLab.ps1)'
$env:MEFOR_AUTH_AD_BIND_PASSWORD = (New-Object System.Net.NetworkCredential('', $bind)).Password
$env:MEFOR_AUTH_OIDC_CLIENT_SECRET = (New-Object System.Net.NetworkCredential('', $secret)).Password
try {
    if ($Mode -eq 'ProvisionAdmin') {
        & $mf provision-admin --username labadmin --email labadmin@example.org --service-config $cfg
    } elseif ($Mode -eq 'Verify') {
        $vargs = @('verify', '--section', 'federation', '--config', (Join-Path $root 'config'), '--service-config', $cfg)
        if ($ReportJson) { $vargs += @('--report-json', $ReportJson) }
        & $mf @vargs
    } else {
        $Host.UI.RawUI.WindowTitle = 'MEFOR-FEDLAB-274 engine'
        & $mf serve --config (Join-Path $root 'config') --service-config $cfg
    }
} finally {
    Remove-Item Env:\MEFOR_AUTH_AD_BIND_PASSWORD, Env:\MEFOR_AUTH_OIDC_CLIENT_SECRET -ErrorAction SilentlyContinue
}
'@

# ------------------------------------------------------------------ the run

function Test-HostElevated {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Vm([string]$Name) {
    $vm = @(Get-VM | Where-Object { $_.Name -eq $Name })
    if ($vm.Count -ne 1) { throw "STOP     $($vm.Count) VMs are named $Name, not 1; nothing changed" }
    if ([string]$vm[0].State -ne 'Running') { throw "STOP     $Name is $($vm[0].State), not Running; this script never starts or stops a VM; nothing changed" }
}

function Invoke-FederationLab {
    if (-not (Test-HostElevated)) { throw 'STOP     run this from a console started with Run as administrator; nothing changed' }
    if ($Host.Name -ne 'ConsoleHost') { throw "STOP     run this in a real console window (this host is '$($Host.Name)'), so the password prompts reach you; nothing changed" }
    Import-Module Hyper-V
    $doDir = $Part -in 'All', 'Directory'; $doAdfs = $Part -in 'All', 'Adfs'; $doEng = $Part -in 'All', 'Engine'
    # Only the VMs this part touches; the setup's Engine part also reads the directory and AD FS.
    $needDc = $doDir -or ($doEng -and -not $Undo); $needAdfs = $doAdfs -or ($doEng -and -not $Undo)
    if ($needDc) { Assert-Vm $DcVm }
    if ($needAdfs) { Assert-Vm $AdfsVm }
    if ($doEng) { Assert-Vm $EngineVm }
    if ($doEng -and -not $Undo) {
        if (-not $Wheelhouse -or -not (Test-Path -LiteralPath $Wheelhouse -PathType Container)) { throw "STOP     -Wheelhouse must name a folder of wheels on this host (it was '$Wheelhouse'); nothing changed" }
        if (-not $PythonInstaller -or -not (Test-Path -LiteralPath $PythonInstaller -PathType Leaf)) { throw "STOP     -PythonInstaller must name the python.org 3.14 x64 installer on this host (it was '$PythonInstaller'); nothing changed" }
    }

    $mode = 'SETUP'
    if ($Undo) { $mode = 'UNDO' }
    if ($Plan) { $mode += ' (PLAN: nothing changes)' }
    Write-Host "==== MEFOR-FEDLAB-274 $mode on $LabDomain; engine port $EnginePort ===="
    $cred = New-Object System.Management.Automation.PSCredential($AdminUser, (Read-Secret "Password of $AdminUser (a $LabDomain domain administrator)"))
    $base = @{ Plan = [bool]$Plan; Undo = [bool]$Undo; Marker = $Marker; MarkerFile = '.mefor-fedlab-274' }

    # Every read first, so -Plan reports the farm and the port before it lists any change.
    $redirect = Get-RedirectUri $EnginePort
    $dir = $null; $farm = $null; $endpoints = $null
    if ($needDc) {
        $dir = Invoke-LabGuest $DcVm $cred 'the directory read' $ReadDirectory $base
        if ([string]$dir.DnsRoot -ne $LabDomain) { throw "STOP     $DcVm serves '$($dir.DnsRoot)', not $LabDomain; nothing changed" }
        Write-Host "domain $($dir.DnsRoot) ($($dir.DomainDn)); DC $($dir.DcFqdn)"
    }
    if ($needAdfs) {
        $farm = Invoke-LabGuest $AdfsVm $cred 'the AD FS farm read' $AdfsFarmBody $base
        Write-Host "AD FS on ${AdfsVm}: role '$($farm.Role)', primary '$($farm.PrimaryComputerName)', nodes '$($farm.Nodes)', farm behavior '$($farm.FarmBehavior)', service name $($farm.HostName), OS $($farm.OsCaption)"
        Write-Host "AD FS service certificate chain built on ${AdfsVm}: $($farm.ChainBuiltOnAdfs); root $($farm.RootThumbprint)"
        if ($farm.ClientId) { Write-Host "AD FS client $($farm.ClientId) from an earlier run, redirect URI(s) $($farm.RedirectUris)" }
        $stop = Get-AdfsPrimaryVerdict $farm $AdfsVm
        if ($stop -and $doAdfs) { throw $stop }
        if ($stop) { Write-Host $stop }
    }
    if (-not $Undo -and $needAdfs) {
        if (-not $farm.Discovery) { throw "STOP     $AdfsVm could not read https://$($farm.HostName)/adfs/.well-known/openid-configuration ($($farm.DiscoveryError)); nothing changed" }
        $endpoints = ConvertFrom-AdfsDiscovery $farm.Discovery $farm.HostName
        Write-Host "AD FS issuer $($endpoints.Issuer); token $($endpoints.Token); keys $($endpoints.Jwks)"
    }
    if ($doEng) {
        $readP = $base + @{ Port = $EnginePort; Root = $EngineRoot; DcFqdn = ''; FsHost = '' }
        if ($dir) { $readP.DcFqdn = $dir.DcFqdn }
        if ($endpoints) { $readP.FsHost = $endpoints.Host }
        $engRead = Invoke-LabGuest $EngineVm $cred 'the engine host read' $EngineReadBody $readP
        Write-Host "${EngineVm}: domain $($engRead.Domain); $($engRead.ExistingEngine) (read only)"
        Write-Host "${EngineVm} cluster groups (read only): $($engRead.Cluster)"
        Write-Host "${EngineVm}: port $EnginePort in use: $($engRead.PortInUse) $($engRead.PortOwner); portproxy: $($engRead.PortProxy)"
        Write-Host "${EngineVm}: $($engRead.Ldaps)"
        Write-Host "${EngineVm}: $($engRead.FsProbe); hosts-file line from this script: $($engRead.HostsLineOurs)"
    }
    if (-not $Undo -and $doEng) {
        # Refused whatever made it busy, the lab engine from an earlier run included: stop that first.
        if ($engRead.PortInUse) { throw "STOP     port $EnginePort is in use on $EngineVm ($($engRead.PortOwner)); stop the lab engine if it is yours, or pick a free -EnginePort; nothing changed" }
        if ($engRead.FolderExists -and -not $engRead.FolderIsOurs) { throw "STOP     $EngineRoot exists on $EngineVm without this script's marker file; nothing changed" }
        if (-not $farm.RootB64 -or -not $farm.ChainBuiltOnAdfs) { throw "STOP     $AdfsVm could not build its service certificate's chain, so there is no root to trust on $EngineVm; nothing changed" }
        if ($farm.ClientId -and -not $doAdfs -and (@($farm.RedirectUris -split ' ') -notcontains $redirect)) { throw "STOP     the AD FS client is registered for '$($farm.RedirectUris)', not $redirect; run -Undo -Part Adfs, then -Part Adfs with this port; nothing changed" }
    }

    if ($Undo) {
        if ($doEng) { Write-Lines (Invoke-LabGuest $EngineVm $cred 'the engine undo' $EngineBody ($base + @{ Root = $EngineRoot })) }
        if ($doAdfs) { Write-Lines (Invoke-LabGuest $AdfsVm $cred 'the AD FS undo' $AdfsAppBody $base) }
        if ($doDir) { Write-Lines (Invoke-LabGuest $DcVm $cred 'the directory undo' $DirectoryBody $base) }
        Write-Host '==== UNDO done. Anything it could not remove is on a HELD line above ===='
        return
    }

    if ($doDir) {
        $dirP = $base + @{ ForeignSuffix = $ForeignSuffix }
        if (-not $Plan) {
            $dirP.UserPassword = Read-Secret 'Password for the lab users jdoe, asmith, psmith and l18attacker (lab only, used nowhere else)'
            $dirP.BindPassword = Read-Secret 'Password for the bind account svc-fedlab-bind (lab only)'
        }
        Write-Lines (Invoke-LabGuest $DcVm $cred 'the directory setup' $DirectoryBody $dirP)
    }
    $clientId = ''
    if ($farm) { $clientId = [string]$farm.ClientId }
    if ($doAdfs) {
        $out = Invoke-LabGuest $AdfsVm $cred 'the AD FS setup' $AdfsAppBody ($base + @{ RedirectUri = $redirect })
        Write-Lines $out
        $app = @($out | Where-Object { $_ -isnot [string] -and $_.ClientId }) | Select-Object -First 1
        if ($app) {
            $clientId = [string]$app.ClientId
            Write-Host "CLIENT ID      $clientId"
            if ($app.ClientSecret) {
                Write-Host 'CLIENT SECRET  shown once here and written nowhere; copy it now for start-engine.ps1 on the engine VM:'
                Write-Host "               $($app.ClientSecret)"
            }
        }
    }
    if ($doEng) {
        if (-not $clientId -and -not $Plan) { throw 'STOP     no AD FS client id: run -Part Adfs (or All) first; the engine part changed nothing' }
        $toml = ConvertTo-LabServiceToml @{
            StorePath = "$EngineRoot\data\messagefoundry.db".Replace('\', '/'); Port = $EnginePort
            DcFqdn = $dir.DcFqdn; Domain = $LabDomain; DomainDn = $dir.DomainDn
            BindDn = "CN=svc-fedlab-bind,OU=$Marker,$($dir.DomainDn)"; Endpoints = $endpoints; ClientId = $clientId
            AmrAsMfa = 'http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password'
        }
        $stage = "$EngineRoot\stage"
        $engP = $base + @{
            Root = $EngineRoot; RootB64 = $farm.RootB64; RootThumbprint = $farm.RootThumbprint; Packages = $Packages; Toml = $toml
            StartScript = $StartEngineScript.Replace('__ENGINEVM__', $EngineVm)
            InstallerInGuest = "$stage\" + (Split-Path -Leaf $PythonInstaller); WheelhouseInGuest = "$stage\wheelhouse"
            HostsLine = ''
            Connections = ConvertTo-LabConnectionsToml ("$EngineRoot\data\outbox".Replace('\', '/'))
        }
        if ($AdfsAddressForHostsFile) { $engP.HostsLine = "$AdfsAddressForHostsFile $($endpoints.Host) # $Marker" }
        Write-Lines (Invoke-LabGuest $EngineVm $cred 'the engine folder' $EngineFolderBody ($base + @{ Root = $EngineRoot; Stage = $stage }))
        if ($Plan) { Write-Host "PLAN     copy $PythonInstaller, $Wheelhouse and Run-274-LabCells.ps1 to $EngineVm $EngineRoot" }
        else {
            $s = New-PSSession -VMName $EngineVm -Credential $cred
            try {
                Copy-Item -ToSession $s -LiteralPath $PythonInstaller -Destination $stage -Force
                # The folder's contents, into the wheelhouse folder the folder step made, so a re-run
                # replaces the wheels rather than nesting a second copy pip would not scan.
                Copy-Item -ToSession $s -Path (Join-Path $Wheelhouse '*') -Destination "$stage\wheelhouse" -Recurse -Force
                Copy-Item -ToSession $s -LiteralPath (Join-Path $PSScriptRoot 'Run-274-LabCells.ps1') -Destination $EngineRoot -Force
                Write-Host "DONE     copied the installer, the wheelhouse and Run-274-LabCells.ps1 to $EngineVm $EngineRoot"
            } finally { Remove-PSSession $s }
        }
        Write-Lines (Invoke-LabGuest $EngineVm $cred 'the engine setup' $EngineBody $engP)
        if ($Plan) { Write-Host '---- the service config it would write (client id filled in on the real run):'; Write-Host $toml }
    }
    Write-Host "==== $mode done. Next: the README beside this script, 'The commands, in order', step 3 ===="
}

Invoke-FederationLab
