# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  Starts the federation lab engine (BACKLOG #274) in this window, on the engine VM, from the
  folder Setup-274Lab.ps1 made; or runs provision-admin against its store (-Command
  ProvisionAdmin), or `verify --section federation` (-Command Verify).

.DESCRIPTION
  LAB ONLY. Runs on the engine VM (APP01 by default), in a console the owner signed in to as the
  lab administrator. It never touches the existing MessageFoundry service, its folders (C:\mefor, C:\mefor-stage) or
  port 8765: it runs the lab venv's own python from -EngineRoot, in the foreground, as no service.
  Stop it with Ctrl+C.

  SECRETS. The OIDC client secret (printed once by Setup-274Lab.ps1 -Action Apply) and the password
  of the directory lookup account svc274lab are read with Read-Host -AsSecureString, put into this
  process's environment as MEFOR_AUTH_OIDC_CLIENT_SECRET and MEFOR_AUTH_AD_BIND_PASSWORD for the
  engine it starts, and removed again when the engine exits. Neither is written anywhere. The engine
  loads its settings with both present, so provision-admin and verify need them too.

  -AlsoAllowUsernameDomain adds UPN suffixes to [auth].oidc_allowed_username_domains for this start
  only, through MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS (cell L18's legitimate leg). Without it
  that variable is not set, and the config file's list is in force. The file is not changed.

  Every other MEFOR_* variable in this window is cleared for the child (serve, provision-admin or
  verify) and restored after it exits, so a stray value cannot override the lab config. The cleared
  names are printed; their values never are.

  CIRCUIT BREAKERS (CLAUDE.md section 5): the computer name must be -LabHost, and the Hyper-V
  data-exchange values must name -LabVM on -HyperVHost.

.EXAMPLE
  .\Start-274LabEngine.ps1 -LabHost APP01 -EnginePort 18443
.EXAMPLE
  .\Start-274LabEngine.ps1 -LabHost APP01 -EnginePort 18443 -Command ProvisionAdmin -Username lab274admin
.EXAMPLE
  .\Start-274LabEngine.ps1 -LabHost APP01 -EnginePort 18443 -AlsoAllowUsernameDomain foreign.example
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string]$LabHost,
    [Parameter(Mandatory)][ValidateRange(1024, 65535)][int]$EnginePort,
    [ValidatePattern('^([A-Za-z0-9][A-Za-z0-9-]{0,14})?\z')][string]$LabVM = '',
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,14}\z')][string]$HyperVHost = 'MEFORHV01',
    [ValidatePattern('^[A-Za-z]:\\[A-Za-z0-9._\\-]+\z')][string]$EngineRoot = 'C:\mefor-274lab',
    [string]$LabDomain = 'lab.mefor.internal',
    [string[]]$AlsoAllowUsernameDomain = @(),
    [ValidateSet('Serve', 'ProvisionAdmin', 'Verify')][string]$Command = 'Serve',
    [ValidatePattern('^([A-Za-z0-9._-]{1,64})?\z')][string]$Username = ''
)

if ([Environment]::MachineName -ne $LabHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on $LabHost, but this is $([Environment]::MachineName); nothing ran" } }
if (-not $LabVM) { $LabVM = $LabHost }
$kvp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
$vmSeen = ''; $hostSeen = ''
if ($kvp) { $vmSeen = [string]$kvp.VirtualMachineName; $hostSeen = [string]$kvp.PhysicalHostName }
if ($vmSeen -ne $LabVM -or $hostSeen -ne $HyperVHost) { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run inside the Hyper-V VM $LabVM on $HyperVHost, but this machine reports VM '$vmSeen' on host '$hostSeen'; nothing ran" } }

$ErrorActionPreference = 'Stop'

# --- pure helpers (tests lift these by the PowerShell AST and run them as written) ----------------

function Get-LabServeArguments([string]$Root) {
    # -I and -X disable-remote-debug as the shipped service starts the engine (BACKLOG #2700); the
    # project root is the lab folder, so env() values and the minted certificate stay inside it.
    @('-I', '-X', 'disable-remote-debug', '-m', 'messagefoundry', 'serve',
        '--config', "$Root\config", '--service-config', "$Root\messagefoundry.toml",
        '--db', "$Root\store.db", '--env', 'lab', '--project-root', $Root)
}

function Get-LabProvisionArguments([string]$Root, [string]$Name, [string]$Domain) {
    @('-I', '-X', 'disable-remote-debug', '-m', 'messagefoundry', 'provision-admin',
        '--username', $Name, '--email', "$Name@$Domain",
        '--service-config', "$Root\messagefoundry.toml", '--db', "$Root\store.db")
}

function Get-LabVerifyArguments([string]$Root, [string]$ReportJson) {
    @('-I', '-X', 'disable-remote-debug', '-m', 'messagefoundry', 'verify', '--section', 'federation',
        '--config', "$Root\config", '--service-config', "$Root\messagefoundry.toml", '--report-json', $ReportJson)
}

function Get-ConfiguredPort([string]$TomlText) {
    # The [api] port the setup wrote; 0 when it is not there.
    $section = ''
    foreach ($line in ($TomlText -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^\[([A-Za-z0-9_.]+)\]$') { $section = $Matches[1]; continue }
        if ($section -eq 'api' -and $t -match '^port\s*=\s*([0-9]+)\s*(#.*)?$') { return [int]$Matches[1] }
    }
    0
}

function Get-LabUsernameDomains([string]$Domain, [string[]]$Also) {
    # The value of MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS: the lab domain first, then each extra
    # suffix once. A suffix that is not a plain DNS name is refused rather than passed on.
    $out = New-Object System.Collections.ArrayList
    foreach ($d in @($Domain) + @($Also)) {
        $v = ([string]$d).Trim().ToLowerInvariant()
        if ($v -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\z') { throw "not a DNS suffix: '$d'" }
        if (-not $out.Contains($v)) { [void]$out.Add($v) }
    }
    @($out) -join ','
}

function Invoke-WithLabEnvironment([System.Collections.IDictionary]$Vars, [scriptblock]$Run) {
    # Runs $Run with every MEFOR_* variable cleared except $Vars, which it sets. A stray caller value
    # such as MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS would otherwise override the lab config (cell
    # L18). It prints the cleared NAMES only, never a value, and restores the caller's values after.
    $saved = @{}
    foreach ($e in @([Environment]::GetEnvironmentVariables('Process').GetEnumerator())) {
        $n = [string]$e.Key
        if ($n.ToUpperInvariant().StartsWith('MEFOR_')) { $saved[$n] = [string]$e.Value }
    }
    $cleared = @(@($saved.Keys) | Where-Object { -not $Vars.Contains($_) } | Sort-Object)
    if ($cleared.Count) { Write-Host "MEFOR_* variables cleared for this run (names only): $($cleared -join ', ')" }
    try {
        # Remove-Item on the Env: drive, not SetEnvironmentVariable($n, $null): under pwsh 7 the
        # latter still handed the child the name with an empty value (measured by the test).
        foreach ($n in @($saved.Keys)) { Remove-Item -LiteralPath "Env:$n" -ErrorAction SilentlyContinue }
        foreach ($k in @($Vars.Keys)) { [Environment]::SetEnvironmentVariable([string]$k, [string]$Vars[$k], 'Process') }
        & $Run
    } finally {
        foreach ($k in @($Vars.Keys)) { Remove-Item -LiteralPath "Env:$k" -ErrorAction SilentlyContinue }
        foreach ($n in @($saved.Keys)) { [Environment]::SetEnvironmentVariable($n, $saved[$n], 'Process') }
    }
}

function ConvertFrom-Secure([Security.SecureString]$Secure) {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

# --- run ------------------------------------------------------------------------------------------

function Invoke-LabEngine {
    $joined = [string](Get-CimInstance Win32_ComputerSystem).Domain
    if ($joined -ne $LabDomain) { throw "STOP     this host is joined to '$joined', not $LabDomain; nothing ran" }
    if (-not (Test-Path -LiteralPath (Join-Path $EngineRoot 'mefor-274lab.created'))) { throw "STOP     $EngineRoot holds no lab install from Setup-274Lab.ps1; nothing ran" }
    $py = Join-Path $EngineRoot 'venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $py)) { throw "STOP     no lab venv at $py; nothing ran" }
    $configured = Get-ConfiguredPort ([IO.File]::ReadAllText((Join-Path $EngineRoot 'messagefoundry.toml')))
    if ($configured -ne $EnginePort) { throw "STOP     the lab config's [api] port is $configured, not -EnginePort $EnginePort; nothing ran" }
    if ($EnginePort -eq 8765) { throw 'STOP     8765 is the existing service''s port; nothing ran' }
    if ($Command -ne 'Verify' -and @(Get-NetTCPConnection -LocalPort $EnginePort -State Listen -ErrorAction SilentlyContinue).Count) { throw "STOP     something already listens on $EnginePort; nothing ran" }
    switch ($Command) {
        'ProvisionAdmin' {
            if (-not $Username) { throw 'STOP     -Command ProvisionAdmin needs -Username; nothing ran' }
            $engineArgs = Get-LabProvisionArguments $EngineRoot $Username $LabDomain
        }
        'Verify' { $engineArgs = Get-LabVerifyArguments $EngineRoot (Join-Path $EngineRoot "verify-federation-$(Get-Date -Format 'yyyyMMdd-HHmmss').json") }
        default { $engineArgs = Get-LabServeArguments $EngineRoot }
    }

    $secret = Read-Host -AsSecureString 'OIDC client secret (printed once by Setup-274Lab.ps1 -Action Apply)'
    $bind = Read-Host -AsSecureString 'Password of the lab directory lookup account svc274lab'
    if ($secret.Length -eq 0 -or $bind.Length -eq 0) { throw 'STOP     a secret was left empty; nothing ran' }
    $vars = [ordered]@{
        MEFOR_AUTH_OIDC_CLIENT_SECRET = (ConvertFrom-Secure $secret)
        MEFOR_AUTH_AD_BIND_PASSWORD = (ConvertFrom-Secure $bind)
    }
    # Only with extra suffixes, so otherwise the config file's list is the one in force.
    if (@($AlsoAllowUsernameDomain).Count) {
        $vars['MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS'] = Get-LabUsernameDomains $LabDomain $AlsoAllowUsernameDomain
        Write-Host "allowed username domains for this start: $($vars['MEFOR_AUTH_OIDC_ALLOWED_USERNAME_DOMAINS'])"
    }
    Push-Location -LiteralPath $EngineRoot
    try {
        Invoke-WithLabEnvironment $vars {
            Write-Host "running: $py $($engineArgs -join ' ')"
            & $py @engineArgs
            Write-Host "it exited with code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

Invoke-LabEngine
