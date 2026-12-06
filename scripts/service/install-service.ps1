# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Install MessageFoundry as a Windows background service using NSSM.

.DESCRIPTION
    Registers the MessageFoundry engine ("messagefoundry serve") as a Windows service
    via NSSM (https://nssm.cc). The service starts on boot, restarts on crash, captures
    stdout/stderr to rotating log files, and is stopped with Ctrl+C so the engine drains
    connections cleanly (the ASGI lifespan calls engine.stop()).

    Run from an elevated (Administrator) PowerShell prompt.

.EXAMPLE
    .\install-service.ps1 -Environment prod -Config D:\hl7\config
    .\install-service.ps1 -Environment prod -Config D:\hl7\config -Port 9000 -LogLevel INFO -DataDir D:\MEFOR
#>
[CmdletBinding()]
param(
    [string]$NssmPath,
    # Where the nssm.exe the service runs is kept (BACKLOG #2364). It must be a folder only
    # administrators can write, and the script refuses one that is not: this script runs that file as
    # administrator, and the SCM starts it as the service account. Not under -DataDir, where the
    # engine's own account has modify rights.
    [string]$NssmDir = "$env:ProgramFiles\MessageFoundry\nssm",
    # messagefoundry/service_status.py's _SAFE_SERVICE_NAME, the one service-name guard, so this
    # installer cannot register a name the tray, the CLI and the net-helper scripts then refuse.
    # Pinned by tests/test_net_helper_install_scripts.py (BACKLOG #1680). At most 255 characters,
    # the longest registry key name, since the name is the service's key (BACKLOG #5997).
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]{0,254}\z', Options = 'None')][string]$ServiceName = "MessageFoundry",
    # The engine's console-script launcher, e.g. <venv>\Scripts\messagefoundry.exe. It names the
    # INSTALL the service runs from. The service does not run it: it runs the Python interpreter of
    # that install directly, so the interpreter options below reach it (vault BACKLOG #2701).
    # Defaults to the admin-only install root, "$env:ProgramFiles\MessageFoundry\engine", which the
    # installer builds with -EngineWheel and checks either way (vault BACKLOG #2626). A passed one
    # is checked the same way, so a checkout's venv, which its developers can write, is refused.
    [string]$AppExe,
    # The interpreter the service runs. Defaults to the python.exe of the install -AppExe is in:
    # beside it for a virtual environment, one folder up for a system-wide install. Pass it when
    # neither is right. It must be able to import messagefoundry in isolated mode, which leaves
    # out the user's own site directory, so a `pip install --user` copy will not do.
    [string]$PythonExe,
    # Build the default install root from this engine wheel before checking it (vault BACKLOG
    # #2626). Off unless passed: the installer cannot choose a wheel, or the hash it must have, by
    # itself, and it never falls back to an editable checkout. Needs -EngineWheelSha256 and
    # -RequirementsLockSha256. Refused with -AppExe or -PythonExe, when the root already exists,
    # even empty, and with an -NssmDir inside it. Build-EngineInstall lists the steps.
    [string]$EngineWheel,
    # The SHA-256 the -EngineWheel file must have, from the release you verified. requirements.lock
    # pins the dependencies and not the engine wheel, so this is the pin on the engine itself.
    [string]$EngineWheelSha256,
    # The hash-locked dependency list -EngineWheel installs with --require-hashes. Defaults to
    # requirements.lock in the wheel's folder.
    [string]$RequirementsLock,
    # The SHA-256 the -RequirementsLock file must have. It shows only that pip reads the file you
    # hashed. No signature covers the lock, so check it against the release tag first; its hashes
    # bind the dependencies only as far as that check does.
    [string]$RequirementsLockSha256,
    # The Python -EngineWheel makes the virtual environment from. The venv's python.exe starts it,
    # so the service runs it too. Defaults to the first python on PATH. Get-EngineBuildProblem
    # says what it refuses.
    [string]$BasePython,
    # A folder of dependency wheels -EngineWheel installs from with no index, for a host that cannot
    # reach pypi.org (vault BACKLOG #4597). Its *.whl files are copied into the root first, and pip
    # reads that copy. The lock's --require-hashes still pins each one, so a wheel the lock does not
    # name by hash is not installed. Off unless passed.
    [string]$Wheelhouse,
    # The config directory the service loads. Required: it used to default to the checkout's
    # samples\config, a demo graph in a folder its developers can write (vault BACKLOG #2626).
    [string]$Config,
    # The service settings file (messagefoundry.toml), registered as an absolute --service-config.
    # Without it, the installer registers <ProjectRoot>\messagefoundry.toml, or the working
    # directory's when -Config is a drive root, when that file exists, and refuses when it does not: `serve` as the service refuses to start
    # with no --service-config (vault BACKLOG #2626).
    [string]$ServiceConfig,
    # The config-repo root the value file environments\<env>.toml resolves under, registered as
    # --project-root. Without it, the installer uses the folder above -Config, the layout
    # docs/INSTALL-GUIDE.md shows, for every install (vault BACKLOG #2626).
    [string]$ProjectRoot,
    [string]$DbPath,
    [string]$DataDir = "C:\ProgramData\MessageFoundry",
    # The secrets directory (vault BACKLOG #2595 slice C, ADR 0214). Created restricted, and named to
    # the service as MEFOR_SECRETS_DIRECTORY in its NSSM environment. Default: the directory the
    # service already names, else <DataDir>-secrets, beside the data directory.
    [string]$SecretsDir,
    # The custody directory (vault BACKLOG #3411, ADR 0214's 2026-11-22 amendment), made only under
    # [store].key_provider = 'host'. Created owned by Administrators, with the service account allowed
    # to read it and add a file to it and nothing else, and named to the service as
    # MEFOR_CUSTODY_DIRECTORY in its NSSM environment. Default: the directory the service already
    # names, else <DataDir>-custody, beside the data directory.
    [string]$CustodyDir,
    [string]$ListenHost = "127.0.0.1",
    [int]$Port = 8765,
    # Least-privilege service account (DEPLOY-1). Override the default run-as with a specific account -
    # a dedicated low-privilege user, a gMSA, or a different virtual account, e.g.
    # -ServiceAccount "NT SERVICE\MessageFoundry" (no password). It needs only read on -Config and
    # read/write on -DataDir. When omitted, the service now DEFAULTS to the per-service virtual account
    # NT SERVICE\<ServiceName> (least-privilege, no password) unless -AllowLocalSystem is passed. See
    # docs/SERVICE.md.
    [string]$ServiceAccount,
    [SecureString]$ServiceAccountPassword,
    # Least-privilege posture (#224, built on #99): the service now DEFAULTS to a least-privilege virtual
    # account (NT SERVICE\<ServiceName>) instead of LocalSystem. Pass -AllowLocalSystem to opt OUT and run
    # as LocalSystem (the most-privileged local account) intentionally - it is required to get LocalSystem
    # now that the default is flipped. An explicit -ServiceAccount always wins over both. See docs/SERVICE.md
    # "Least-privilege service account".
    [switch]$AllowLocalSystem,
    # gMSA preflight (#99): when -ServiceAccount names a group Managed Service Account (a name ending in
    # '$', e.g. DOMAIN\svc$), the installer runs Test-ADServiceAccount and grants SeServiceLogonRight
    # before registering the service. Pass -SkipGmsaPreflight to skip it (e.g. when the account is
    # pre-provisioned by a separate runbook). On a non-domain / RSAT-less box the preflight degrades
    # gracefully (skips with a message), never hard-fails. See docs/DEPLOY-SERVER-DB.md.
    [switch]$SkipGmsaPreflight,
    # The service token (vault BACKLOG #2702). When the service runs as its own virtual account,
    # NT SERVICE\<ServiceName>, the installer sets its SID type to "restricted". Windows then starts
    # it with a write-restricted token: a grant to Users or to Authenticated Users no longer lets it
    # write. Pass -SkipRestrictedServiceSid to leave the SID type at "none", for a host where the
    # engine must write somewhere you cannot grant to NT SERVICE\<ServiceName>. The privilege list
    # is set with or without this switch. docs/SERVICE.md "Restrict the service token" says what
    # such a token may write.
    [switch]$SkipRestrictedServiceSid,
    # Keep the environment variables an existing service already carries (BACKLOG #6310). A rerun
    # over a registered service refuses, before anything acts, naming each variable and never its
    # value, when its NSSM AppEnvironmentExtra or AppEnvironment list or its SCM Environment value
    # holds one this installer did not write. Pass this switch to keep them all; each is still named.
    [switch]$KeepServiceEnvironment,
    # Opt-in: strip inherited ACEs from the config dir and lock it to SYSTEM + Administrators + the
    # service account (RX). The in-process source-trust guard (SEC-003) refuses to load config from a
    # dir/module a low-privileged principal can write, so this one flag satisfies that requirement.
    # It locks the value file's folder the same way, and the settings file's folder when that is a
    # folder of its own, because `serve` refuses a start whose value or settings file another account
    # can write (vault BACKLOG #2626). It refuses a -Config that is a volume root, a junction, or a
    # folder holding the data directory, the checkout or the install.
    # Default OFF because the config dir often lives inside a developer's repo, where stripping
    # inheritance is surprising; for production point -Config at a dedicated admin-owned dir and pass
    # this switch (see docs/SERVICE.md "Lock down the config directory (CONFIG-2)").
    [switch]$LockConfigDir,
    # Opt-in: suppress Windows Error Reporting crash dumps for the engine image MACHINE-WIDE (ADR 0152
    # Phase 0). A WER dump of a running engine writes in-flight HL7 bodies, decrypted plaintext and the
    # unwrapped DEK to a file outside the store's encryption, ACLs and retention sweep. The engine
    # already applies the process-local half of this at every `serve` (SetErrorMode + WerSetFlags, see
    # messagefoundry/crashdump.py), but HKLM LocalDumps and the WER exclusion list are MACHINE POLICY -
    # Microsoft documents local dump collection as controlled independently of the rest of WER, so it
    # fires even for a process that set every flag it can. Only this switch closes that half. Default
    # OFF because it writes HKLM keys by IMAGE NAME (which affects every process of that name on the
    # box, not just this service) - an explicit operator decision, not a side effect of installing.
    [switch]$SuppressCrashDumps,
    [ValidateSet("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")]
    [string]$LogLevel = "INFO",
    # Active environment NAME (ADR 0017): selects environments/<name>.toml + the instance's PHI
    # posture. REQUIRED -- `serve` refuses to start without it (no silent default), so this script
    # validates it up front rather than installing a service that immediately exits. Built-in names
    # dev/staging/prod carry a default posture; a custom name also needs [ai].data_class +
    # [ai].production set in the service config. (Named -Environment, not -Env, to avoid colliding
    # with PowerShell's $env: automatic variable used below.)
    [string]$Environment
)

$ErrorActionPreference = "Stop"
# The native calls below whose exit decides a step are followed by their own $LASTEXITCODE check,
# which says what the exit means: a warning, a rollback such as Disable-RefusedService, or a throw
# naming the step. At least some others, such as best-effort icacls calls, rely on a read-back or
# on nothing. On PowerShell 7.4 and later a caller's session with this preference set to $true
# would turn a non-zero exit into an error, which "Stop" makes a throw before any check runs. The script
# inherits the caller's value unless it sets its own (BACKLOG #7215).
$PSNativeCommandUseErrorActionPreference = $false

# Pinned NSSM release, auto-downloaded if not already present (so end users need no manual setup).
# $NssmSha256 is the hash of the ARCHIVE, so it can check a download and nothing else. The hash of the
# nssm.exe inside it is $NssmExeSha256, in the pinned-hash block below, and that is the one every
# copy is checked against before it runs.
$NssmUrl = "https://nssm.cc/release/nssm-2.24.zip"
$NssmSha256 = "727D1E42275C605E0F04ABA98095C38A8E1E46DEF453CDFFCE42869428AA6743"
# Tried in order when $NssmUrl fails, so an nssm.cc outage does not stop an install (BACKLOG #2504).
# A mirror is as safe as the primary only because every download is checked against $NssmSha256
# before it is opened. Add only a copy whose bytes you have hashed against that pin.
#
# The Internet Archive's raw capture (the id_ suffix) of $NssmUrl. Measured 2026-10-01: the archive
# hashes to $NssmSha256 and its win64 nssm.exe to $NssmExeSha256. The Archive recorded one payload
# digest for this URL in every capture from 2015 to 2025.
$NssmMirrorUrls = @(
    "https://web.archive.org/web/20250427013751id_/https://nssm.cc/release/nssm-2.24.zip"
)

# BEGIN pinned-hash check (kept byte-identical in install-service.ps1 and install-net-helper.ps1;
# guarded by tests/test_nssm_pin.py, which fails if the two copies drift)
#
# The SHA-256 of nssm.exe itself: the win64 binary in the NSSM 2.24 archive that install-service.ps1
# pins as $NssmSha256. Both installers check every nssm.exe they copy or run against this value,
# whichever source it came from - -NssmPath, PATH, an installed copy, or a download (BACKLOG #2364).
# Only the download used to be checked. The two uninstallers do not run nssm at all. The block also
# carries the folder check, the registration read-back and the nssm argument guards, which both
# installers need (BACKLOG #6308).
$NssmExeSha256 = "F689EE9AF94B00E9E3F0BB072B34CAAF207F32DCB4F5782FC9CA351DF9A06C97"

function Get-FilePinProblem {
    <#
      Why the file at $Path does not match the pinned SHA-256 $Expected, or "" when it does.

      RETURNED, NOT THROWN, so each caller decides what a mismatch means: refuse to go on, or skip to
      another source. The message names both hashes, so an operator can compare them against the
      channel the pin came from. A file that cannot be hashed is a mismatch, never a pass.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Expected)
    try {
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path -ErrorAction Stop).Hash
    } catch {
        return ("'$Path' could not be hashed ($($_.Exception.Message)), so nothing checked it " +
            "against the pinned SHA-256 $Expected")
    }
    if ($actual -ne $Expected) { return "'$Path' has SHA-256 $actual, not the pinned $Expected" }
    return ""
}


function Get-BroadWriteHolders {
    <#
      Principals who can write $Path, or can make themselves able to, beyond the five that always
      may. Two arms: the OWNER, and Allow-write entries on the DACL.

      Returns an empty array when the directory is administrator-only, which is what makes "the
      folder is safe" a reading rather than an assumption.

      NOT install-service.ps1's Get-BroadAclResidue, and deliberately not a copy of it. That one
      allows the engine's service account, because the engine has to write its data directory; it
      takes any plain Allow entry rather than write-class ones, plus every entry that is not a
      plain allow or deny, and it has no owner arm. Here nothing
      outside the five may write at all - whoever can write this folder can replace a binary that
      an administrator runs, or that later runs as SYSTEM. Same shape, different question; naming them apart keeps a reader from
      assuming one answers the other's.
    #>
    param([Parameter(Mandatory)][string]$Path)
    # The same five principals messagefoundry/config/wiring.py's _WIN_TRUSTED_SIDS trusts, for the
    # same reason. Keep OWNER RIGHTS in particular: that module's comment records that S-1-3-0 and S-1-3-4 both
    # appear on ordinary inherited ACLs and must not be refused. Omitting S-1-3-4 would be a false
    # REFUSAL, and in install-net-helper.ps1 its only escape is -AllowBroadAcl, which downgrades the
    # whole check to a warning -- so one false positive would disable the gate.
    $allowed = @(
        "S-1-5-18",                                                                # SYSTEM
        "S-1-5-32-544",                                                            # Administrators
        "S-1-3-0",                                                                 # CREATOR OWNER
        "S-1-3-4",                                                                 # OWNER RIGHTS
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"           # TrustedInstaller
    )
    $rights = [Security.AccessControl.FileSystemRights]
    # THE TWO GENERIC BITS ARE IN THE MASK ON PURPOSE, and leaving them out is why a first version of
    # this was quietly weaker than it looked. FileSystemRights names no GENERIC_ALL or GENERIC_WRITE,
    # and a real Program Files ACL is full of them: measured on Windows 11 26200, five of its
    # fourteen entries render as the bare numbers 268435456 (GENERIC_ALL) and -1610612736
    # (GENERIC_READ|GENERIC_EXECUTE). Those are the inherit-only templates that decide what a file
    # CREATED in the folder gets - which is exactly the binary this install is about to write - and
    # none of the named bits below intersects them. So a GENERIC_ALL for Users would have passed a
    # mask built only from the named rights.
    $genericAll = 0x10000000
    $genericWrite = 0x40000000
    $writeMask = [int]($rights::WriteData -bor $rights::AppendData -bor $rights::WriteAttributes -bor
        $rights::WriteExtendedAttributes -bor $rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
        $rights::ChangePermissions -bor $rights::TakeOwnership) -bor $genericAll -bor $genericWrite
    $found = @()
    # RETURNED AS A RESIDUE, NOT THROWN. An unreadable DACL is not "the folder is fine", so it has to
    # reach the caller - but throwing from here made install-net-helper.ps1's refusal message name
    # -AllowBroadAcl as the escape when that switch is not consulted until AFTER this call. An operator following
    # that instruction got the identical refusal: a dead end, and exactly the false-premise defect
    # the rest of this script is written against. Returned as a finding instead, so the one decision
    # about -AllowBroadAcl covers all three ways this can come back non-empty.
    #
    # -LiteralPath, NOT -Path. Measured: for a directory whose name holds '[' or ']', `Get-Acl -Path`
    # returns $null WITHOUT raising, even under -ErrorAction Stop - so the catch never fires and the
    # arms below read a null object.
    $acl = $null
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch {
        return @("the permissions of '$Path' could not be read ($($_.Exception.Message)), so " +
            "nothing established who can write there")
    }
    if ($null -eq $acl) {
        return @("the permissions of '$Path' could not be read (Get-Acl returned nothing), so " +
            "nothing established who can write there")
    }

    # THE OWNER ARM, and the DACL alone is not the question. An owner holds WRITE_DAC implicitly, so
    # a low-privilege owner can rewrite the DACL whatever it says today and then replace a binary
    # this install is about to have the SCM start as SYSTEM. messagefoundry/config/wiring.py's
    # _evaluate_config_dacl carries the same arm for the same reason (SEC-003, CWE-732); a check
    # without it reports a clean folder for exactly that case.
    #
    # AND IT TAKES THE WELL-KNOWN ADMIN RIDs TOO, which the literal list cannot cover: that module's
    # _WIN_ADMIN_RIDS records that the built-in Administrator (500), Domain Admins (512), Schema
    # Admins (518) and Enterprise Admins (519) vary per domain. Without them a folder an admin ran
    # `takeown` on, or one restored from a backup, is refused for being owned by an administrator.
    $ownerSid = $null
    try {
        $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    } catch { $ownerSid = "$($acl.Owner)" }
    # COMPARED AS TEXT, NOT CAST. A RID is a 32-bit UNSIGNED value and [int] is signed, so casting
    # overflows on a real SID: measured, TrustedInstaller's last group is 2271478464 and
    # `[int]"2271478464"` throws "Value was either too large or too small for an Int32" -- which
    # under $ErrorActionPreference = "Stop" aborted this whole check on an ordinary Program Files
    # folder. A string compare answers the only question being asked and cannot overflow.
    #
    # ONLY INSIDE A MACHINE OR DOMAIN SID (BACKLOG #6184): S-1-5-21, exactly three sub-authorities,
    # then the RID, the shape wiring.py's _is_well_known_admin_sid takes, and stricter than it: the
    # sub-authorities must be digits and the RID exactly 500, 512, 518 or 519, so '-0500' is not
    # one. It keeps that function's recorded limit: any machine's authority passes, not only this
    # one's or a trusted domain's.
    # A match on the last group alone also took
    # an AppContainer or cloud SID that happens to end in 500, and, when GetOwner threw, the owner's
    # untranslated NAME, such as 'CONTOSO\svc-500'. [0-9], not \d, which matches other scripts'
    # digits; -cmatch, because a SID's 'S' is upper case; \z, not $, which also matches before a
    # trailing line feed.
    $adminOwner = $ownerSid -cmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(500|512|518|519)\z'
    if (($allowed -notcontains $ownerSid) -and (-not $adminOwner)) {
        $found += "$($acl.Owner) (owner, so implicitly WRITE_DAC)"
    }

    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if (([int]$rule.FileSystemRights -band $writeMask) -eq 0) { continue }
        $name = "$($rule.IdentityReference)"
        # $allowed holds SIDs only, so an untranslatable identity falls back to its own text and is
        # REPORTED rather than skipped: a SID nobody can translate is still a grant, and dropping it
        # would turn a residue into a clean result.
        $sid = $name
        try {
            $sid = $rule.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]).Value
        } catch { }
        if ($allowed -notcontains $sid) { $found += "$name ($($rule.FileSystemRights))" }
    }
    return ($found | Select-Object -Unique)
}
function Get-ServiceImageProblem {
    <#
      Why the service's registration does not start "$Path", quoted, or "" when it does.

      QUOTED OR NOTHING. An unquoted path with a space in it is CWE-428: the SCM tries each prefix
      that ends at a space, so C:\Program Files\... is first tried as C:\Program.exe. NSSM 2.24
      registers its own path unquoted, so Set-ServiceImage quotes it, and this accepts only that.
      Arguments after the quoted path are allowed. Read from the service's registry key with
      -LiteralPath, so the service name is never parsed as a wildcard or a query.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Path)
    $line = ""
    try {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        $line = "$((Get-ItemProperty -LiteralPath $key -Name ImagePath -ErrorAction Stop).ImagePath)".Trim()
    } catch { }
    $quoted = "`"$Path`""
    if (($line -eq $quoted) -or $line.StartsWith("$quoted ", [StringComparison]::OrdinalIgnoreCase)) {
        return ""
    }
    return "'$ServiceName' is registered to start '$line', not the checked copy $quoted"
}

function Set-ServiceImage {
    <#
      Point the service's registration at "$Path", quoted, and read it back. Throws when it cannot.

      This is what makes the checked copy the one the SCM starts. `nssm set` never changes the
      image path, `nssm install` writes it unquoted, and a registration from an earlier install can
      name any nssm.exe at all. Win32_Service.Change calls ChangeServiceConfig, which the SCM
      applies at once; editing ImagePath in the registry would wait for a reboot. It is not passed
      through sc.exe because Windows PowerShell 5.1 does not escape the quotes inside a native
      argument.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Path)
    if (-not (Get-ServiceImageProblem -ServiceName $ServiceName -Path $Path)) { return }
    $svc = Get-CimInstance Win32_Service -ErrorAction Stop |
        Where-Object { $_.Name -eq $ServiceName } | Select-Object -First 1
    if (-not $svc) { throw "'$ServiceName' is not registered, so its image path cannot be set." }
    $result = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = "`"$Path`"" }
    if ($result.ReturnValue -ne 0) {
        throw ("Could not point '$ServiceName' at `"$Path`": Win32_Service.Change returned " +
            "$($result.ReturnValue).")
    }
    $problem = Get-ServiceImageProblem -ServiceName $ServiceName -Path $Path
    if ($problem) { throw "$problem, although Win32_Service.Change reported success." }
}
function Set-ServiceAccount {
    <#
      Set the account a service runs as through the SCM, and read it back. Throws when it cannot.

      NOT `nssm set ObjectName`. NSSM 2.24, the build this repository pins, refuses a virtual account.
      Measured on both hosted Windows runners in CI run 36590581708 (2026-09-29): "Invalid account
      name!" and "Setting ObjectName requires both a username and password", exit 6. Win32_Service.
      Change calls ChangeServiceConfig, which takes all three forms the installers use.

      THE PASSWORD ARGUMENT DEPENDS ON THE ACCOUNT. ChangeServiceConfig wants lpPassword NULL for a
      virtual or managed account, so StartPassword is left out of the call for those rather than sent
      as "". LocalSystem and the two NT AUTHORITY service accounts take an empty string. Any other
      account takes the -Password it was given.

      THE PASSWORD NEVER REACHES A MESSAGE (BACKLOG #1573). It arrives as a SecureString and becomes
      plaintext only inside the argument table of the one call, which is emptied in `finally`. Every
      message here is built from the account name and a return code. When a password was passed, a
      failed call's own exception text is left out too, because nothing guarantees it does not echo
      its arguments.

      THE NAME IS CANONICALISED FIRST, as `nssm set ObjectName` did: a bare user name or a UPN is
      translated to its SID and back, to the DOMAIN\user form ChangeServiceConfig wants and stores.
      A name that does not translate yet, such as a virtual account before its service exists, is
      sent as given.

      A FAILURE DISABLES THE SERVICE before the throw. The script stops there, before the data
      directory is locked down, and a fresh registration would otherwise start at the next boot as
      NSSM's default, LocalSystem.
    #>
    param(
        [Parameter(Mandatory)][string]$ServiceName,
        [Parameter(Mandatory)][string]$Account,
        [SecureString]$Password
    )
    $fail = {
        param([string]$Why)
        throw "$Why $(Disable-RefusedService -ServiceName $ServiceName -Consequence 'it cannot start as the wrong account')"
    }
    $svc = Get-CimInstance Win32_Service -ErrorAction Stop |
        Where-Object { $_.Name -eq $ServiceName } | Select-Object -First 1
    if (-not $svc) { throw "'$ServiceName' is not registered, so its run-as account cannot be set." }
    $builtin = $Account -match '^(\.\\)?LocalSystem$|^NT AUTHORITY\\(LocalService|NetworkService|SYSTEM)$'
    if (-not $builtin) {
        try {
            $Account = ([Security.Principal.NTAccount]$Account).Translate(
                [Security.Principal.SecurityIdentifier]).Translate([Security.Principal.NTAccount]).Value
        } catch { }
    }
    $arguments = @{ StartName = $Account }
    if ($builtin) { $arguments['StartPassword'] = "" }
    $bstr = [IntPtr]::Zero
    $result = $null
    $failure = $null
    try {
        if ($Password) {
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
            $arguments['StartPassword'] = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        }
        $result = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments $arguments -ErrorAction Stop
    } catch {
        $failure = if ($Password) { "the call failed" } else { $_.Exception.Message }
    } finally {
        $arguments.Remove('StartPassword')
        if ($bstr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    if ($failure) {
        & $fail "Could not set '$ServiceName' to run as '$Account' (Win32_Service.Change: $failure)."
    }
    if ($result.ReturnValue -ne 0) {
        & $fail ("Could not set '$ServiceName' to run as '$Account': Win32_Service.Change returned " +
            "$($result.ReturnValue).")
    }
    # Read back from the service's own key. The SCM keeps a ".\" prefix when it was given one, so the
    # two sides are compared without it.
    $stored = ""
    try {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        $stored = "$((Get-ItemProperty -LiteralPath $key -Name ObjectName -ErrorAction Stop).ObjectName)"
    } catch { }
    if (($stored -replace '^\.\\', '') -ne ($Account -replace '^\.\\', '')) {
        & $fail ("'$ServiceName' runs as '$stored', not '$Account', although Win32_Service.Change " +
            "reported success.")
    }
}

function Disable-RefusedService {
    <#
      Set $ServiceName to Disabled after a refusal, and return the sentence that says what happened:
      that it was set to Disabled, so $Consequence, or that it could not be and must be disabled by
      hand before the next boot. The refusal message reports this, rather than assuming it.

      ONLY THE SERVICE WHOSE NAME IS $ServiceName (BACKLOG #5402). Set-Service -Name also takes a
      DISPLAY name, so the service is found by Name and disabled as the object (-InputObject); a name
      that matches no service exactly is reported as not disabled. A failed SCM read is
      reported with its own message, not as a missing service. The hand advice names sc.exe,
      which opens a service by its name only.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Consequence)
    try {
        try { $found = @(Get-Service -Name $ServiceName -ErrorAction Stop) } catch {
            if ("$($_.FullyQualifiedErrorId)" -notlike 'NoServiceFoundForGivenName,*') { throw }
            $found = @()
        }
        $exact = $found | Where-Object { $_.Name -eq $ServiceName } | Select-Object -First 1
        if (-not $exact) { throw "no service is named exactly '$ServiceName'" }
        Set-Service -InputObject $exact -StartupType Disabled -ErrorAction Stop
        return "'$ServiceName' was set to Disabled so $Consequence."
    } catch {
        return ("WARNING: '$ServiceName' could NOT be set to Disabled ($($_.Exception.Message)), so " +
            "it may start at the next boot. Disable it by hand: sc.exe config `"$ServiceName`" " +
            "start= disabled.")
    }
}

function Get-NssmHomeProblem {
    <#
      Who, other than administrators, could replace $File: through the file itself, its folder, or
      any folder above that up to, not including, the drive root. "" when nobody.

      $File may name several files, as the engine install check does (vault BACKLOG #2626) and the
      helper install check does (BACKLOG #6308). Each folder is then read once, however many of the
      files sit below it, and a holder of a file itself is named with that file's path.

      THE PARENTS COUNT. Whoever can delete or rename a folder's child can move the checked folder
      aside and put their own in its place. The drive root is left out because Windows lets
      Authenticated Users create folders there by default, which moves nothing that already exists.
    #>
    param([Parameter(Mandatory)][string[]]$File)
    $found = @()
    # Case-insensitive keys, as Windows paths are.
    $read = @{}
    foreach ($one in $File) {
        if (Test-Path -LiteralPath $one) {
            $found += @(Get-BroadWriteHolders -Path $one | ForEach-Object {
                if ($File.Count -gt 1) { "$_ on '$one'" } else { $_ } })
        }
        $dir = Split-Path -Parent $one
        while ($dir -and (Split-Path -Parent $dir)) {
            if (-not $read.ContainsKey($dir)) {
                $read[$dir] = $true
                $found += @(Get-BroadWriteHolders -Path $dir | ForEach-Object { "$_ on '$dir'" })
            }
            $dir = Split-Path -Parent $dir
        }
    }
    return ($found -join "; ")
}

function Assert-NoNssmExpansion {
    <#
      Throw when $Path holds '%'. nssm stores at least the service's arguments, interpreter path,
      working directory and log paths as expandable strings and expands %NAME% at start, and the
      SCM expands the image path that names nssm.exe. Either way the service would use a path
      other than the one this installer checked (vault BACKLOG #2626, #6308).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    if ($Path.Contains('%')) { throw "A path the service is registered with cannot contain '%': $Path" }
}

function Test-LegacyNativeArgumentPassing {
    <#
      Whether this host hands a native program its arguments the old way: Windows PowerShell 5.1,
      PowerShell 7.0 to 7.2, or a later one set to 'Legacy'. Such a host puts an argument that holds
      a space inside double quotes and does not escape the double quotes already in it, so the
      program's parser strips them (vault BACKLOG #2626). PowerShell 7.3 and later escape them for a
      program such as nssm.exe.
    #>
    $mode = Get-Variable -Name PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    return (-not $mode) -or ($mode -eq 'Legacy')
}

function ConvertTo-NativeArgument {
    <#
      $Value as one argument that reaches a native program unchanged. With -Legacy (see
      Test-LegacyNativeArgumentPassing), each double quote is escaped as the program's parser reads
      it: the backslashes before it are doubled and a backslash goes in front of it. When $Value
      holds white space, the host adds quotes around it, so its trailing backslashes are doubled
      as well. Without -Legacy the host escapes, so $Value goes as it is.

      At least Invoke-Nssm, Invoke-EngineBuildStep and Invoke-HelperNssm send every argument through
      this (BACKLOG #6308). Measured
      2026-10-11 on Windows PowerShell 5.1.26100: without it, nssm received --config
      "D:\hl7 cfg\config" as two words with no quotes.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value, [switch]$Legacy)
    if (-not $Legacy) { return $Value }
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    if ($escaped -match '\s') { $escaped = $escaped -replace '(\\+)$', '$1$1' }
    return $escaped
}
# END pinned-hash check

function Set-AdminOnlyAcl {
    <#
      Make a folder or file this script created administrator-only: inheritance off, SYSTEM and
      Administrators full control, Users and Authenticated Users read and execute, and Administrators
      as the owner.

      A NEW FOLDER IS NOT ADMINISTRATOR-ONLY BY DEFAULT on every host. Under the "Object creator"
      default-owner policy its owner is the individual operator, and Program Files' inheritable
      CREATOR OWNER entry gives that operator full control of it. Measured by the 2026-09-29 review
      of this change: a child of a folder carrying CREATOR OWNER:(OI)(CI)(IO)F gets
      '<creator>:(I)(F)'. Either one is a write path Get-BroadWriteHolders refuses. So the ACL is set
      rather than inherited. Best-effort: the check that follows reads the result either way.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $grants = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX",
        "*S-1-5-11:(OI)(CI)RX")
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $grants = @("*S-1-5-18:F", "*S-1-5-32-544:F", "*S-1-5-32-545:RX", "*S-1-5-11:RX")
    }
    & icacls $Path /inheritance:r /grant:r @grants | Out-Null
    & icacls $Path /setowner "*S-1-5-32-544" | Out-Null
}

function New-AdminOnlyFolder {
    <#
      Create $Path and any missing folder above it, and give each folder this call creates an
      administrator-only access list and owner (Set-AdminOnlyAcl). A folder that already existed
      is left as it is: its permissions are the operator's choice, and each caller reads them with
      Get-NssmHomeProblem afterwards. Returns nothing.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $missing = @()
    $probe = $Path
    while ($probe -and -not (Test-Path -LiteralPath $probe)) {
        $missing = @($probe) + $missing
        $probe = Split-Path -Parent $probe
    }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    foreach ($dir in $missing) { Set-AdminOnlyAcl -Path $dir }
}

function Resolve-Nssm {
    <#
      The nssm.exe this install runs, and registers the service with: the copy in -NssmDir, a folder
      only administrators can write (BACKLOG #2364).

      WHY A FOLDER OF ITS OWN. The registration names an nssm.exe by path, and this script runs that
      file as administrator. It used to be cached in <DataDir>\bin, where the engine's own account
      has modify rights. From there, code running as the engine could replace the file, plant a DLL
      beside it, or turn the folder into a junction, for the next install to run as administrator. A
      hash check sees only the first of those three. So the copy lives where only administrators can
      write, and Get-NssmHomeProblem reads that from the file, its folder and the folders above,
      rather than assuming it. With nobody else able to write there, nothing can change the copy
      between this check and its use.

      Every source is checked against $NssmExeSha256 before it is copied in:
        installed  the copy already in -NssmDir. Used as it is when it passes, and REFUSED when it
                   does not, because only an administrator can have changed it.
        -NssmPath  refused on a mismatch. The operator named that file.
        PATH       skipped with a warning on a mismatch. A package manager's nssm may be another
                   build, which is ordinary and not an attack.
        download   the archive is checked against $NssmSha256, then its nssm.exe against the pin.

      TWO COPIES THAT PASS THE PIN ARE THE SAME BYTES, so a passing installed copy is never
      overwritten. That also means a reinstall never copies over the image a running service holds
      open.
    #>
    param([string]$Provided, [Parameter(Mandatory)][string]$NssmDir)

    New-AdminOnlyFolder -Path $NssmDir | Out-Null
    $target = Join-Path $NssmDir "nssm.exe"
    $refuse = {
        param($holders)
        throw ("'$target' is not administrator-only: $holders. Whoever can write there can replace " +
            "the nssm.exe this script runs as administrator, or plant a DLL beside it. Pass " +
            "-NssmDir with a folder under Program Files, or fix its permissions, and re-run.")
    }
    $holders = Get-NssmHomeProblem -File $target
    if ($holders) { & $refuse $holders }

    $source = $null
    if ($Provided) {
        if (-not (Test-Path -LiteralPath $Provided)) { throw "NSSM not found at: $Provided" }
        $source = (Resolve-Path -LiteralPath $Provided).Path
        $problem = Get-FilePinProblem -Path $source -Expected $NssmExeSha256
        if ($problem) {
            throw ("Refusing -NssmPath: $problem. Pass the win64 nssm.exe from the NSSM 2.24 " +
                "release, or leave -NssmPath out and this script downloads and checks it.")
        }
    }
    if (Test-Path -LiteralPath $target) {
        $problem = Get-FilePinProblem -Path $target -Expected $NssmExeSha256
        if ($problem) {
            throw ("Refusing the installed NSSM: $problem. Only an administrator can write " +
                "'$NssmDir', so find out what changed it. Then delete it and re-run.")
        }
        return $target
    }
    if (-not $source) {
        $onPath = Get-Command nssm -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($onPath) {
            $problem = Get-FilePinProblem -Path $onPath.Source -Expected $NssmExeSha256
            if (-not $problem) { $source = $onPath.Source }
            else {
                Write-Warning ("Not using the nssm on PATH: $problem. Downloading the pinned release " +
                    "instead. With no internet access, pass -NssmPath with the win64 nssm.exe from " +
                    "nssm-2.24.zip.")
            }
        }
    }
    if ($source) {
        Copy-Item -LiteralPath $source -Destination $target -Force
    } else {
        Save-PinnedNssm -Destination $target
    }
    # The new file's owner follows the same default-owner policy as a new folder, so it is set too.
    Set-AdminOnlyAcl -Path $target
    # The COPY is what runs, so the copy is what gets checked. With the download, a mismatch here
    # means the two pins disagree: a binary pin that does not match the pinned archive is wrong.
    $problem = Get-FilePinProblem -Path $target -Expected $NssmExeSha256
    $holders = Get-NssmHomeProblem -File $target
    if ($problem -or $holders) {
        Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        if ($holders) { & $refuse $holders }
        throw "The nssm.exe copied into '$NssmDir' failed its check: $problem."
    }
    Write-Host "NSSM installed to $target"
    return $target
}

function Save-PinnedNssm {
    <#
      Download the pinned NSSM archive, check it against $NssmSha256, and write its win64 nssm.exe to
      $Destination. The caller checks the written file against $NssmExeSha256.

      $NssmUrl first, then each of $NssmMirrorUrls. The first download that matches $NssmSha256 is
      the one used. A source that fails, or serves other bytes, is skipped with a warning; nothing
      from it is opened. When no source matches, this throws and writes nothing.
    #>
    param([Parameter(Mandatory)][string]$Destination)
    Write-Host "NSSM not found - downloading the pinned release ..."
    # GetTempPath, not $env:TEMP. The variable is unset on Linux pwsh, where the tests lift this
    # function, and Join-Path refuses a null. On Windows GetTempPath reads TMP, then TEMP, then falls
    # back to the profile, so it names the same folder.
    #
    # A NEW FOLDER OF ITS OWN FOR EVERY RUN, created without -Force so an existing one is an error. The
    # fixed names this used before could be pre-created by another user wherever the temp folder is
    # shared - C:\Windows\Temp when this runs as SYSTEM - and a recursive delete of a planted junction
    # there would follow it. The pins still check what comes out; this keeps the cleanup to our own
    # files.
    $temp = [IO.Path]::GetTempPath()
    $work = Join-Path $temp ("nssm-mefor-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $extract = Join-Path $work "extract"
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        # Timeouts, so a source that hangs does not keep the mirrors from being tried. -TimeoutSec
        # covers the connection and the response headers. A body that stalls after them is covered
        # by -OperationTimeoutSeconds on PowerShell 7.4 and later, which otherwise waits forever,
        # and by the framework's own read timeout, about five minutes, on Windows PowerShell 5.1.
        $timeouts = @{ TimeoutSec = 60 }
        if ((Get-Command Invoke-WebRequest).Parameters.ContainsKey("OperationTimeoutSeconds")) {
            $timeouts["OperationTimeoutSeconds"] = 180
        }
        $failures = @()
        $verified = $false
        $attempt = 0
        foreach ($url in @(@($NssmUrl) + @($NssmMirrorUrls) | Where-Object { $_ })) {
            # A file of its own per source, so a rejected download that cannot be deleted is never
            # mistaken for the next source's.
            $attempt++
            $zip = Join-Path $work "nssm-2.24-$attempt.zip"
            Write-Host "  trying $url"
            try {
                Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing @timeouts
                $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
            } catch {
                $failures += "$url : $($_.Exception.Message)"
                Write-Warning "NSSM download failed from $url : $($_.Exception.Message)"
                continue
            }
            if ($hash -ne $NssmSha256) {
                Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
                $failures += "$url : failed integrity check (got $hash, expected $NssmSha256)"
                Write-Warning ("NSSM download from $url failed integrity check (got $hash, " +
                    "expected $NssmSha256). Not using it.")
                continue
            }
            $verified = $true
            break
        }
        if (-not $verified) {
            # Every download is in $work, which the finally below deletes.
            throw ("NSSM download failed from every source, so nothing was installed. With no " +
                "internet access, pass -NssmPath with the win64 nssm.exe from nssm-2.24.zip. " +
                "Sources: " + ($failures -join " | "))
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $extract
        $exe = Get-ChildItem -Path $extract -Recurse -Filter nssm.exe |
            Where-Object { $_.Directory.Name -eq "win64" } | Select-Object -First 1
        if (-not $exe) { throw "win64\nssm.exe not found in the downloaded NSSM archive." }
        Copy-Item -LiteralPath $exe.FullName -Destination $Destination -Force
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}


function Get-WellKnownBroadSids {
    <#
      The well-known broad principals the data, secrets and config directory lockdowns remove, as
      icacls '*SID' arguments. At least these, not all of them: Set-SecureDataDirAcl says why the
      read-back that follows each removal is what catches the rest.
    #>
    return @(
        "*S-1-1-0",       # Everyone
        "*S-1-5-32-545",  # BUILTIN\Users
        "*S-1-5-11",      # Authenticated Users
        "*S-1-5-4",       # INTERACTIVE
        "*S-1-3-0",       # CREATOR OWNER
        "*S-1-3-4",       # OWNER RIGHTS
        "*S-1-5-32-546",  # Guests
        "*S-1-5-7"        # ANONYMOUS LOGON
    )
}

function Set-SecureDataDirAcl {
    <#
      Lock the data/log directory down to SYSTEM + Administrators (+ the service account). NSSM
      captures the engine's stdout/stderr under here, and those logs are a PHI sink (parallel to the
      DB), so they must not be world-readable - this mirrors the runtime DB lockdown (_secure_file /
      STORE-2). Review finding H-13. Best-effort: a failure warns but never aborts the install.
      Well-known SIDs so it works on non-English Windows.

      `/inheritance:r /grant:r` IS NOT A LOCKDOWN ON ITS OWN, and that was the shape here until
      BACKLOG #1699 built the first test that read the DACL back. /inheritance:r removes INHERITED
      ACEs; /grant:r replaces the permissions of the principals it NAMES. An EXPLICIT ACE for any
      other principal survives both. Measured: an explicit BUILTIN\Users:(OI)(CI)RX on the data dir
      came through the old call untouched, propagated to the logs directory beneath it, and icacls
      exited 0 - so the installer reported a hardened PHI sink over a world-readable one.

      ProgramData's own BUILTIN\Users ACE is inherited, which is why the default path looked correct
      and the gap stayed invisible. It bites wherever the data dir is NOT freshly created under
      ProgramData: an operator pointing -DataDir at an existing directory or share, a dir made by
      another tool, or a reinstall after somebody granted access by hand.

      So the explicit broad ACEs are removed as well, and then the resulting DACL is READ BACK. The
      named removals cover AT LEAST the well-known broad principals listed below - not all of them,
      and the list is not a closed set: Power Users (S-1-5-32-547) and Remote Desktop Users
      (S-1-5-32-555) are two it does not name. That is what the read-back is for. It catches
      whatever the list missed and NAMES it, rather than leaving the caller to believe a lockdown
      that did not happen, so an omission degrades to a warning the operator must act on rather than
      to a silent exposure.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Account)
    # *S-1-5-18 = NT AUTHORITY\SYSTEM, *S-1-5-32-544 = BUILTIN\Administrators. (OI)(CI)F is inherited
    # by the files/dirs beneath $Path (the logs, db, and bin).
    $grants = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    if ($Account) { $grants += "${Account}:(OI)(CI)M" }  # service account: read/write its data + logs
    & icacls $Path /inheritance:r /grant:r @grants | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning ("Could not restrict ACLs on '$Path' (icacls exit $LASTEXITCODE); ensure it is " +
            "not world-readable - the captured logs can contain operational/PHI detail (docs/PHI.md).")
        return
    }
    # Drop any EXPLICIT broad ACE the grant above left standing. Removing a SID that is not present
    # is a no-op and still exits 0, so the whole set goes in one call. Well-known SIDs, so this works
    # on non-English Windows (an English host prints "BUILTIN\Users"; a German one does not).
    #
    # OWNER RIGHTS (S-1-3-4) is in the set and CREATOR OWNER (S-1-3-0) does not cover it. CREATOR
    # OWNER materializes into an ACE for the creating principal at creation time; OWNER RIGHTS stays
    # S-1-3-4 in the DACL and is evaluated against whoever owns the object AT ACCESS TIME. The owner
    # is not a fixed principal - any Administrator can take ownership, and the service account owns
    # every log file it creates - so it is a standing grant to a moving target over a PHI sink.
    # Measured 2026-09-18 on the CI windows-2022 and windows-2025 runners, and reproduced locally: an
    # EXPLICIT OWNER RIGHTS ACE on the data dir came through `/inheritance:r /grant:r` untouched with
    # icacls exiting 0, propagated to the logs directory beneath it, and only the read-back saw it.
    # Removing the ACE does not lock the owner out: with no S-1-3-4 ACE constraining them, Windows
    # falls back to the owner's implicit READ_CONTROL + WRITE_DAC.
    $broad = Get-WellKnownBroadSids
    & icacls $Path /remove:g @broad | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning ("Could not remove broad-principal ACEs from '$Path' (icacls exit " +
            "$LASTEXITCODE); check it by hand with 'icacls $Path' - the captured logs are a PHI sink " +
            "(docs/PHI.md).")
        return
    }
    $residue = Get-BroadAclResidue -Path $Path -Account $Account
    if ($residue) {
        Write-Warning ("'$Path' still grants access to, or carries an entry the installer cannot " +
            "judge for: $($residue -join ', '). The engine's logs " +
            "under it can contain operational/PHI detail (docs/PHI.md); remove those grants by hand " +
            "or point -DataDir at a directory only SYSTEM and Administrators can reach.")
    }
}

function Set-DataDirOwner {
    <#
      Make BUILTIN\Administrators the OWNER of the data directory (ADR 0183 Wave 0b). The engine gives
      the store trio the directory's principals only when the directory's owner is SYSTEM,
      Administrators or a per-service virtual run-as account (NT SERVICE\<name>), because an owner
      keeps WRITE_DAC whatever the DACL says. A named user run-as account, a local user or a gMSA,
      never qualifies as the owner.
      New-Item leaves the owner to the host's default-owner policy: Administrators for an elevated
      member under the default, but the creating USER under "Object creator", and the hosted CI
      runners' built-in Administrator (RID 500) was measured owning the objects it creates (CI run
      36039014999). Without this step the store there falls back to owner-only and the service and
      the operator's provision-admin lock each other out. Mirrors Set-SecureConfigAcl's owner step.
      Separate from Set-SecureDataDirAcl so that function's own tests, which run unelevated, are not
      asked to change an owner they cannot. Best-effort: warns, never aborts.
    #>
    param([Parameter(Mandatory)][string]$Path)
    & icacls $Path /setowner "*S-1-5-32-544" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning ("Could not set Administrators as the owner of the data dir '$Path' (icacls " +
            "exit $LASTEXITCODE). The engine then restricts its SQLite store owner-only, and the " +
            "service and provision-admin cannot both open it. Run " +
            "'icacls ""$Path"" /setowner ""*S-1-5-32-544""' elevated.")
    }
}

function Get-FileLinkState {
    <#
      "single" when the file $Path has one name, "hardlink" when it has more, and "unread" when
      that cannot be read. A hard link's other names share the file's access list, so a lockdown of
      one name changes the file under every name it has.

      AN EMPTY LinkType IS NOT ONE NAME. PowerShell reads LinkType by opening the file, and shows it
      empty both for a file with one name and for one it could not open. So only "HardLink" is
      taken from LinkType, and otherwise the names are listed with fsutil: exactly one is "single";
      a failed read, or none listed, is "unread", which every caller refuses or names.

      "absent" when the file is gone and its folder, listed again, no longer holds its name, as a
      log the running service rotated between a walk's listing and this read. There is nothing
      there to lock, so callers skip it. A folder that cannot be listed leaves the file "unread".
    #>
    param([Parameter(Mandatory)][string]$Path)
    $item = $null
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] {
        try {
            $leaf = [System.IO.Path]::GetFileName($Path)
            $names = @([System.IO.Directory]::EnumerateFileSystemEntries([System.IO.Path]::GetDirectoryName($Path)) |
                ForEach-Object { [System.IO.Path]::GetFileName($_) })
            if ($leaf -and $names -notcontains $leaf) { return "absent" }
        } catch { }
        return "unread"
    }
    catch { return "unread" }
    if ($item.PSIsContainer) { return "unread" }
    try { if ("$($item.LinkType)" -eq "HardLink") { return "hardlink" } } catch { }
    $fsutil = Join-Path ([Environment]::SystemDirectory) "fsutil.exe"
    $names = @()
    try {
        $global:LASTEXITCODE = $null
        $names = @(& $fsutil hardlink list $item.FullName 2>$null | Where-Object { "$_".Trim() })
        if ($LASTEXITCODE -ne 0) { return "unread" }
    } catch {
        return "unread"
    }
    if ($names.Count -eq 1) { return "single" }
    if ($names.Count -gt 1) { return "hardlink" }
    return "unread"
}

function Get-FileLinkName {
    <#
      Every name of the file $Path, as full paths, or $null when they cannot be read. fsutil
      hardlink list prints each name from the volume's root, so the volume of $Path is put back in
      front. Only a local NTFS volume answers, as Get-FileLinkState says.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $volume = [System.IO.Path]::GetPathRoot($Path)
    if (-not $volume) { return $null }
    $fsutil = Join-Path ([Environment]::SystemDirectory) "fsutil.exe"
    try {
        $global:LASTEXITCODE = $null
        $lines = @(& $fsutil hardlink list $Path 2>$null | Where-Object { "$_".Trim() })
        if ($LASTEXITCODE -ne 0 -or $lines.Count -eq 0) { return $null }
    } catch {
        return $null
    }
    # Only the line ending is removed: a name's own trailing space or dot is kept, so the
    # dot-or-space check in Get-DataDirProblem sees the name fsutil listed.
    return @($lines | ForEach-Object { $volume.TrimEnd('\') + '\' + "$_".TrimEnd("`r", "`n").TrimStart().TrimStart('\') })
}

function Get-FileIdentity {
    <#
      The file ID of the file the name $Path opens, as fsutil file queryfileid prints it, or $null
      when it cannot be read. Get-FileLinkName spells each name on the drive of the file it read,
      and on a substituted or remapped drive that spelling can open another file, so a caller
      compares this ID with the one the file it found reads before it prints a command for a name.

      A file ID is unique only on its volume, so $null is returned too when $Path, or a folder
      above it below its drive root, is a junction, a link or a mounted volume: with none, a name
      on the same drive letter as a file the walk reached without entering a link is on that
      file's volume. The ID is read as the one 0x hex value fsutil prints, not by its wording.
    #>
    param([Parameter(Mandatory)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { return $null }
    } catch {
        return $null
    }
    if (Get-ReparsePointAncestor -Path $Path) { return $null }
    $fsutil = Join-Path ([Environment]::SystemDirectory) "fsutil.exe"
    try {
        $global:LASTEXITCODE = $null
        $lines = @(& $fsutil file queryfileid $Path 2>$null | Where-Object { "$_".Trim() })
        if ($LASTEXITCODE -ne 0 -or $lines.Count -ne 1) { return $null }
    } catch {
        return $null
    }
    $ids = @([regex]::Matches("$($lines[0])", '\b0x[0-9A-Fa-f]+\b') | ForEach-Object { $_.Value.ToLowerInvariant() })
    if ($ids.Count -ne 1) { return $null }
    return $ids[0]
}

function ConvertTo-PowerShellLiteral {
    <#
      $Value as one PowerShell single-quoted literal, for a command a refusal prints for an
      administrator to paste elevated. A name read from disk or from fsutil may hold a quote, `$(`,
      a backtick or a typographic quote, which PowerShell also reads as a single quote; each quote
      character is doubled, so the name stays one literal and runs nothing.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    return "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value) + "'"
}

function Test-PathSegmentDotOrSpace {
    <#
      $true when any part of $Path ends in a dot or a space. Windows drops a trailing dot or space
      from each part, so Remove-Item, Get-Item, fsutil and icacls would act on another file than
      the one named, such as the store's own, and C:\other.\y.db reads as C:\other\y.db. A part
      that is '.' or '..' ends in a dot and counts too: a name read from disk never has one, so a
      name that does is not the name it was read as. The volume root (C:, \\?\C:, \\server\share)
      and empty parts are not tested.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    $rest = $Path -replace '^[\\/]{2}[?.][\\/]', ''
    $rest = $rest -replace '^(UNC[\\/]|[\\/]{2})[^\\/]+[\\/][^\\/]+', '' -replace '^[A-Za-z]:', ''
    return [bool]@($rest -split '[\\/]' | Where-Object { $_ -match '[. ]$' }).Count
}

function Get-DataDirProblem {
    <#
      Why $Path must not be the data directory, or "" when it may (BACKLOG #6309, #4594). Read
      before anything acts. The data directory's lockdown grants the service account Modify,
      inherited by what is below it, and Set-DataDirTreeAcl resets the log directory $LogDir to
      inherit, so at least these are refused, each with a remedy of its own:

        - $Path cannot be read in one spelling (ConvertTo-ComparablePath), or is a volume root.
        - $Path is, is inside, or holds one of $InstallRoot, or cannot be compared with one: the
          grant would reach the engine the service runs, or a tool folder such as NSSM's, whose
          nssm.exe administrators run elevated.
        - $Path is, is inside or holds $ConfigDir (-Config), or cannot be compared with it: the
          grant would reach the modules the service loads and administrators run through check
          and dryrun.
        - $Path is, or holds, one of $NotHolding, and is, is inside or holds one of $NotWithin:
          the folders Windows and its programs use.
        - Below an existing $Path, a file reparse point that does not read as a symbolic link is
          refused with a remedy that keeps it: it may be a deduplicated, compressed or cloud file,
          which is data, not a link.
        - $Path is a file, a junction, a link or a mounted volume, or one of the last three is
          above it: the lockdown would land wherever it points.
        - Below an existing $Path: a junction, a link or a mounted folder, which the lockdown
          neither changes nor enters, so what it points at keeps its own access; a file with a
          name outside $Path (hard link), whose access list every name shares, which lists every
          name it has (Get-FileLinkName) as a removal line for the operator to choose from only
          when every listed name opens the file found (Get-FileIdentity), and otherwise prints no
          command: a listed name that does not open the found file, or cannot be shown to, is
          blamed on a substituted or remapped drive, with -DataDir spelled on the real volume as
          the remedy; the found file's own file ID unreadable, when it or a folder above it is a
          junction, a link or a mounted volume or the ID query fails, has the remedy of removing
          the unwanted name with a tool, on its real path; and a file whose name count cannot be
          read (Get-FileLinkState). The walk does not enter a link.

      NOT CAUGHT: at least the spellings ConvertTo-ComparablePath keeps apart, such as a
      substituted or mapped drive, a UNC path to this machine and a junction spelling of the
      install root.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$LogDir,
        [AllowEmptyCollection()][string[]]$InstallRoot = @(),
        [AllowEmptyCollection()][string[]]$NotHolding = @(),
        [AllowEmptyCollection()][string[]]$NotWithin = @(),
        [string]$ConfigDir = "")
    $comparable = ConvertTo-ComparablePath $Path
    if (-not $comparable) {
        return ("it could not be read in one spelling, so it cannot be compared with the folders it " +
            "must stay apart from. Pass -DataDir as a plain drive path, with no \\?\ prefix and no name " +
            "ending in a dot or a space")
    }
    $volume = [System.IO.Path]::GetPathRoot($comparable)
    if ($volume -and $comparable.TrimEnd('\') -eq $volume.TrimEnd('\')) {
        return ("it is the root of a volume, and its lockdown would reset the access list of the " +
            "whole volume. Pass -DataDir with a folder below the volume root")
    }
    foreach ($root in @($InstallRoot | Where-Object { $_ })) {
        $inside = Get-PathContainment -Path $Path -Root $root
        $holds = Get-PathContainment -Path $root -Root $Path
        if ($inside -eq "unread" -or $holds -eq "unread") {
            return ("it could not be compared with the engine install or tool folder '$root'. Spell " +
                "-DataDir and the parameter that names '$root' (-NssmDir, -AppExe, -PythonExe or " +
                "-BasePython) as plain drive paths, with no \\?\ prefix and no name ending in a dot " +
                "or a space, and keep -DataDir outside '$root'")
        }
        if ($inside -eq "inside" -or $holds -eq "inside") {
            return ("it is, is inside or holds the engine install or tool folder '$root', so the service " +
                "account's Modify grant there would reach a program the service or an administrator runs. " +
                "Pass -DataDir with a folder outside '$root'")
        }
    }
    if ($ConfigDir) {
        # Its own message: the general "below it or elsewhere" remedy would steer an operator to a
        # -DataDir inside -Config, which this refuses too.
        $inside = Get-PathContainment -Path $Path -Root $ConfigDir
        $holds = Get-PathContainment -Path $ConfigDir -Root $Path
        if ($inside -eq "unread" -or $holds -eq "unread") {
            return ("it could not be compared with -Config '$ConfigDir'. Spell -DataDir and -Config " +
                "as plain drive paths, with no \\?\ prefix and no name ending in a dot or a space, " +
                "and keep -DataDir outside -Config")
        }
        if ($inside -eq "inside" -or $holds -eq "inside") {
            return ("it is, is inside or holds -Config '$ConfigDir', whose modules the service loads " +
                "and administrators run through check and dryrun, and the lockdown would give the " +
                "service account Modify in the folder those modules are loaded from. Keep -DataDir " +
                "outside -Config: pass -DataDir with a folder that neither is, is inside nor holds " +
                "'$ConfigDir'")
        }
    }
    foreach ($folder in @($NotWithin | Where-Object { $_ })) {
        $inside = Get-PathContainment -Path $Path -Root $folder
        $holds = Get-PathContainment -Path $folder -Root $Path
        if ($inside -eq "unread" -or $holds -eq "unread") {
            return ("it could not be compared with '$folder'. Spell -DataDir as a plain drive path " +
                "outside '$folder'")
        }
        if ($inside -eq "inside" -or $holds -eq "inside") {
            return ("it is, is inside or holds '$folder', a folder Windows or a program uses, and the " +
                "lockdown would give the service account Modify over what runs from there. Pass " +
                "-DataDir with a folder outside '$folder', such as one under ProgramData")
        }
    }
    foreach ($folder in @($NotHolding | Where-Object { $_ })) {
        $holds = Get-PathContainment -Path $folder -Root $Path
        if ($holds -eq "unread") {
            return ("it could not be compared with '$folder'. Spell -DataDir as a plain drive path " +
                "that does not hold '$folder'")
        }
        if ($holds -eq "inside") {
            return ("it is or holds '$folder', a folder Windows or a program uses, and the lockdown " +
                "would give the service account Modify there. Pass -DataDir with a folder of the " +
                "service's own, below '$folder' or elsewhere")
        }
    }
    $item = $null
    $absent = $false
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { $absent = $true }
    catch { }
    if (-not $item -and -not $absent) {
        return ("it exists but could not be read, so it cannot be shown not to be a junction. Let " +
            "Administrators read it, and re-run")
    }
    if ($item -and -not $item.PSIsContainer) {
        return "it is a file. Move the file aside, or pass -DataDir with a folder"
    }
    if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        return ("it is a junction, a link or a mounted volume, and the lockdown would land where it " +
            "points. Pass -DataDir with the folder it points to, if that is the one you mean")
    }
    $above = Get-ReparsePointAncestor -Path $Path
    if ($above) {
        return ("$above, and the lockdown would land where that points. Pass -DataDir with a path " +
            "that has no junction, link or mounted volume above it")
    }
    if (-not $item) { return "" }
    $logComparable = ConvertTo-ComparablePath $LogDir
    $pending = New-Object System.Collections.Generic.Queue[string]
    $pending.Enqueue($Path)
    while ($pending.Count -gt 0) {
        $dir = $pending.Dequeue()
        try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) } catch {
            return ("the contents of '$dir' could not be listed ($($_.Exception.Message)). Let " +
                "Administrators list that folder, and re-run")
        }
        foreach ($child in $children) {
            # The logs directory is named by where it is, in its comparable form, never by how a
            # name looks.
            $isLogDir = $child.PSIsContainer -and $logComparable -and
                ((ConvertTo-ComparablePath $child.FullName) -eq $logComparable)
            $named = if ($isLogDir) { "the logs directory '$($child.FullName)'" } else { "'$($child.FullName)'" }
            # Remove-Item, Get-Item, fsutil and icacls drop a trailing dot or space, so a command
            # naming such an item would act on a sibling, such as the store's own file. Only the
            # last part is tested: each folder below the data directory was tested here before the
            # walk entered it.
            if (Test-PathSegmentDotOrSpace ([System.IO.Path]::GetFileName($child.FullName))) {
                return ("$named ends in a dot or a space. Windows tools read such a name as a " +
                    "different file, so no command is given for it: one could act on another file, " +
                    "such as the store's own. Rename or remove it with a tool that takes the exact " +
                    "name, and re-run")
            }
            # Each command a refusal prints sits on a line of its own, with the path as one
            # literal, so an administrator pasting it elevated runs that command and nothing a name
            # holds.
            $literal = ConvertTo-PowerShellLiteral $child.FullName
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $type = ""
                try { $type = "$($child.LinkType)" } catch { }
                # Delete() removes the link itself and never enters what it points to, and
                # -LiteralPath keeps a wildcard character in a name from naming anything else.
                $remove = "    (Get-Item -LiteralPath $literal -Force).Delete()"
                if (-not $child.PSIsContainer -and $type -ne "SymbolicLink") {
                    # A deduplicated, compressed or cloud file is a reparse point too, and data, and
                    # a link this account could not open reads the same, so nothing is deleted on
                    # the strength of this read.
                    return ("$named is a reparse point that does not read as a link: it may be a " +
                        "deduplicated, compressed or cloud file, which holds data, or a link the " +
                        "installer could not open. Read its kind with this command:`n" +
                        "    fsutil reparsepoint query $literal`n" +
                        "Delete it only if that names a symbolic link, with this command:`n$remove`n" +
                        "Otherwise keep it, take the data directory out of deduplication, compression " +
                        "or cloud sync, and re-run")
                }
                return ("$named is a junction, a link or a mounted folder in the data directory, which " +
                    "the lockdown would not follow, so what it points at would keep its own access. " +
                    "Remove the link itself, not what it points to, with this command:`n$remove`n" +
                    "Never use Remove-Item -Recurse, which in Windows PowerShell 5.1 deletes the " +
                    "contents of the folder a junction points to. Then re-run")
            }
            if ($child.PSIsContainer) {
                $pending.Enqueue($child.FullName)
                continue
            }
            switch (Get-FileLinkState -Path $child.FullName) {
                "hardlink" {
                    # Refused when its names cannot be read, when a name has a part ending in a dot
                    # or a space, or when a name is outside $Path; a command is printed only in the
                    # last case, and only once every name opens the file the walk reached. Which
                    # name to remove is the operator's call: the name the walk reached may be the
                    # live store's own (BACKLOG #6309), and the one outside may be a program's own
                    # file.
                    $names = Get-FileLinkName -Path $child.FullName
                    if ($null -eq $names) {
                        return ("$named has a second name (a hard link), and where its other names are " +
                            "could not be read. Check that this command reads it:`n" +
                            "    fsutil hardlink list $literal`n" +
                            "Then re-run")
                    }
                    # Every part of every name is tested before any name is judged inside or out:
                    # C:\data.\y.db reads as C:\data\y.db, inside a data directory C:\data.
                    $odd = @($names | Where-Object { Test-PathSegmentDotOrSpace $_ })
                    if ($odd) {
                        return ("$named has a second name (a hard link), and in its name '$($odd[0])' " +
                            "a part ends in a dot or a space. Windows tools read such a name as a " +
                            "different file, so no command is given for its names: one could act on " +
                            "another file, such as the store's own. Rename or remove the name that was " +
                            "not made on purpose with a tool that takes the exact name, and re-run")
                    }
                    $outside = @($names | Where-Object {
                            (Get-PathContainment -Path $_ -Root $Path) -ne "inside" })
                    if ($outside) {
                        # Each name is spelled on the drive of the file the walk reached, and on a
                        # substituted or remapped drive that spelling can open another file, which
                        # a printed Remove-Item would then delete. A command is printed only when
                        # every name opens the file the walk reached.
                        $found = Get-FileIdentity -Path $child.FullName
                        if (-not $found) {
                            return ("$named has a name outside the data directory (a hard link), and " +
                                "its file ID could not be read, so its listed names cannot be shown to " +
                                "open this same file. No command is given, because one could act on " +
                                "another file. A file ID cannot be read when the item, or a folder above " +
                                "it, is a junction, a link or a mounted volume, or when the ID query " +
                                "fails, for example on a volume that does not answer it. Remove the name " +
                                "that was not made on purpose with a tool, on its real path, and re-run")
                        }
                        $other = @($names | Where-Object { (Get-FileIdentity -Path $_) -ne $found })
                        if ($other) {
                            return ("$named has a name outside the data directory (a hard link), and " +
                                "its listed name '$($other[0])' does not open the same file as the item " +
                                "found, or could not be shown to. This happens on a substituted or " +
                                "remapped drive. No command is given, because one could act on another " +
                                "file. Re-run with -DataDir spelled on the real volume, or remove the name " +
                                "that was not made on purpose with a tool, on its real path")
                        }
                        $removes = @($names | ForEach-Object {
                                "    Remove-Item -LiteralPath $(ConvertTo-PowerShellLiteral $_)" }) -join "`n"
                        return ("$named has a name outside the data directory (a hard link), and its " +
                            "access list, which every name shares, would change with the lockdown. Each " +
                            "of its names is below, as the command that removes that name and leaves " +
                            "the file under its others. The name outside may be a program's own file, " +
                            "so do not remove a name only because it is outside: remove the name that " +
                            "was not made on purpose, by running its line alone:`n$removes`n" +
                            "Then re-run")
                    }
                }
                "unread" {
                    return ("how many names $named has could not be read, so it cannot be shown not to " +
                        "share its access list with a file elsewhere. Check that this command reads it:`n" +
                        "    fsutil hardlink list $literal`n" +
                        "Then re-run. That " +
                        "reads only a local NTFS volume, so a data directory on another volume or " +
                        "a share is refused: keep it on a local NTFS volume. A file whose access " +
                        "list leaves Administrators out reads the same: make Administrators its owner " +
                        "with this command:`n" +
                        "    icacls $literal /L /setowner *S-1-5-32-544`n" +
                        "Then re-run")
                }
            }
        }
    }
    return ""
}

function Set-DataDirTreeAcl {
    <#
      Lock what is already below the data directory $Path, after Set-SecureDataDirAcl has locked
      $Path itself (BACKLOG #6309). That call reaches only the items that inherit from $Path, so a
      log directory or a file already there with inheritance turned off kept its own entries, a
      broad one included. Each item is handled by its role:

        - The log directory $LogDir, and every item below it, are the installer's own: each is
          reset to inherit only from $Path (icacls /reset, one item at a time).
        - Any other item, such as the store's database, which the engine may have made tighter,
          keeps its own list less the well-known broad entries (icacls /remove:g), with two
          kept on purpose. OWNER RIGHTS stays: a folder the engine made owner-only (os.mkdir
          mode 0o700, such as its log spool) lets the engine in through that entry alone, and
          it grants only the item's owner, who holds READ_CONTROL and WRITE_DAC anyway. And
          the engine's public API certificate, a file named from $EngineCertName, which the
          engine lets Users read so the tray can pin it, gets Users read back, and only read.

      Every change is made with /L, so an item that became a link since Get-DataDirProblem read the
      tree is changed itself, never followed, and a queued folder is read again before it is listed,
      so one swapped for a junction since is named, not entered. Nothing closes the window between
      that read and the listing. A junction, link or mounted folder is neither changed nor
      entered, and is named. A file with a second name, or whose name count cannot be read
      (Get-FileLinkState), keeps its entries and is named. Each changed item is read back.

      Returns one string per problem, nothing when the tree is locked. Nothing is changed when
      $Path is not itself locked, since each reset item would then inherit what $Path still grants.
      Best-effort, like Set-SecureDataDirAcl: the caller warns.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$LogDir, [string]$Account,
        # Filled with one "'item': NAME [SID]" per explicit grant the change removed, so the caller
        # can name each one: a broad grant set on a feed's folder, or any explicit grant under the
        # log directory, which /reset drops.
        [System.Collections.Generic.List[string]]$Removed)
    $rootAcl = $null
    try { $rootAcl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { }
    if ((-not $rootAcl) -or (-not $rootAcl.AreAccessRulesProtected) -or
            @(Get-BroadAclResidue -Path $Path -Account $Account -Acl $rootAcl).Count -gt 0) {
        return @("nothing below '$Path' was changed, because '$Path' itself is not locked")
    }
    $broad = Get-WellKnownBroadSids
    # messagefoundry/api_tls_source.py GENERATED_CERT_NAME; a test pins the two together.
    $EngineCertName = "api-generated-cert.pem"
    $ownerRights = "*S-1-3-4"
    $users = "*S-1-5-32-545"
    $logComparable = ConvertTo-ComparablePath $LogDir
    # The explicit allow entries of an item, or $null when they cannot be read, so each grant the
    # change takes away can be named (BACKLOG #6309). SYSTEM, Administrators and the account are
    # granted again by the data directory, so losing an explicit copy of theirs is not named.
    $explicitAllows = {
        param([string]$Item)
        try {
            , @(Get-DaclEntry -Acl (Get-Acl -LiteralPath $Item -ErrorAction Stop) |
                Where-Object { $_.Allow -and -not $_.Inherited })
        } catch { $null }
    }
    $stillGranted = @("S-1-5-18", "S-1-5-32-544")
    if ($Account) {
        try {
            $stillGranted += ([Security.Principal.NTAccount]$Account).Translate(
                [Security.Principal.SecurityIdentifier]).Value
        } catch { }
    }
    $problems = @()
    $pending = New-Object System.Collections.Generic.Queue[object]
    $pending.Enqueue([pscustomobject]@{ Path = $Path; Role = "data" })
    while ($pending.Count -gt 0) {
        $dir = $pending.Dequeue()
        # Read a queued folder again before listing it: one swapped for a junction since it was
        # queued would list its target, and /L protects only an item that is itself a link.
        if ($dir.Path -ne $Path) {
            $again = Get-Item -LiteralPath $dir.Path -Force -ErrorAction SilentlyContinue
            if (-not $again -or -not $again.PSIsContainer -or
                    ($again.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                $problems += "'$($dir.Path)' changed while it was being locked, so nothing in it was"
                continue
            }
        }
        try { $children = @(Get-ChildItem -LiteralPath $dir.Path -Force -ErrorAction Stop) } catch {
            $problems += "the contents of '$($dir.Path)' could not be listed ($($_.Exception.Message))"
            continue
        }
        foreach ($child in $children) {
            $item = $child.FullName
            $isLogDir = $child.PSIsContainer -and $logComparable -and
                ((ConvertTo-ComparablePath $item) -eq $logComparable)
            $role = if ($dir.Role -eq "log" -or $isLogDir) { "log" } else { "data" }
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                $problems += ("'$item' is a junction, a link, a mounted folder or another reparse point, " +
                    "so it was not changed, and what it may point at was not locked")
                continue
            }
            if (-not $child.PSIsContainer) {
                $state = Get-FileLinkState -Path $item
                if ($state -eq "absent") { continue }
                if ($state -eq "hardlink") {
                    $problems += "'$item' has a second name (a hard link), so its entries, which every name shares, were not changed"
                    continue
                }
                if ($state -ne "single") {
                    $problems += "how many names '$item' has could not be read, so its entries were not changed"
                    continue
                }
            }
            $before = & $explicitAllows $item
            $kept = @()
            if ($role -eq "log") { & icacls $item /L /reset | Out-Null }
            else {
                $kept = @($ownerRights)
                & icacls $item /L /remove:g @($broad | Where-Object { $_ -ne $ownerRights }) | Out-Null
                $isCert = (-not $child.PSIsContainer) -and
                    $child.Name.StartsWith($EngineCertName, [StringComparison]::OrdinalIgnoreCase)
                if ($LASTEXITCODE -eq 0 -and $isCert) {
                    $kept += $users
                    & icacls $item /L /grant "$($users):(R)" | Out-Null
                }
            }
            if ($LASTEXITCODE -ne 0) {
                $problems += "the access list of '$item' could not be changed (icacls exit $LASTEXITCODE)"
            }
            if ($null -ne $Removed) {
                $after = & $explicitAllows $item
                if ($null -eq $before -or $null -eq $after) {
                    $Removed.Add("'$item': what it granted before or after could not be read")
                } else {
                    $afterSids = @($after | ForEach-Object { $_.Sid })
                    foreach ($entry in $before) {
                        if ($afterSids -contains $entry.Sid -or $stillGranted -contains $entry.Sid -or
                                ($Account -and $entry.Name -eq $Account)) { continue }
                        $Removed.Add("'$item': $($entry.Name) [$($entry.Sid)]")
                    }
                }
            }
            $residue = @(Get-BroadAclResidue -Path $item -Account $Account -AlsoAllow @($kept | ForEach-Object { $_.TrimStart('*') }))
            if ($residue) {
                $problems += "'$item' still grants access to, or carries an entry the installer cannot judge for: $($residue -join ', ')"
            }
            if ($child.PSIsContainer) { $pending.Enqueue([pscustomobject]@{ Path = $item; Role = $role }) }
        }
    }
    return $problems
}

function Get-BroadAclResidue {
    <#
      READ THE DACL BACK and return the names of any principals holding a plain Allow entry beyond
      SYSTEM, Administrators and the service account, and every object, conditional (callback) or
      other entry that is not a plain allow or deny, whoever it names, the service account's own
      included. Returns an empty array when the directory is locked down, which is what makes "the
      lockdown worked" a reading rather than an assumption.

      THE LIST IS READ FROM THE SECURITY DESCRIPTOR'S BINARY FORM (Get-DaclEntry, BACKLOG #8387), not
      from Get-Acl's .Access, which leaves an object entry out although Windows grants what it says.
      An entry that is not plain is never removed by the callers' icacls /remove:g, and its grant
      depends on more than its SID, so it is named here for the caller to refuse or warn about.

      -Sid returns, instead of names, the SIDs of the plain Allow entries for other principals: the
      ones a caller can remove with icacls '*SID'. A name such as an APPLICATION PACKAGE AUTHORITY
      one is refused by icacls, so the removal goes by SID.

      An unresolvable identity is reported rather than skipped: a SID nobody can translate is still
      a grant, and dropping it here would turn a residue into a clean result.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Account,
        # A list the caller has already read, so a tree walk reads each one once.
        [System.Security.AccessControl.FileSystemSecurity]$Acl,
        [switch]$Sid,
        # SIDs a caller keeps on purpose on this item (Set-DataDirTreeAcl says which and why).
        [string[]]$AlsoAllow = @())
    $allowed = @("S-1-5-18", "S-1-5-32-544") + @($AlsoAllow | Where-Object { $_ })
    if ($Account) {
        try {
            $allowed += ([Security.Principal.NTAccount]$Account).Translate(
                [Security.Principal.SecurityIdentifier]).Value
        } catch {
            # A virtual account's SID may not resolve before the service exists; fall back to the name.
            $allowed += $Account
        }
    }
    $found = @()
    # -LiteralPath: with -Path a name holding '[' or ']' is a wildcard pattern, which can match
    # nothing and return no list at all, and an empty result here reads as a clean one.
    $acl = $Acl
    if ($null -eq $acl) {
        # AN ACL THAT CANNOT BE READ IS NOT A CLEAN ONE (BACKLOG #6309). This used to warn and
        # return nothing, which every caller reads as "locked down". With -Sid there is nothing to
        # name for removal, and every -Sid caller reads the list back without -Sid afterwards.
        $why = "Get-Acl returned nothing"
        try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { $why = $_.Exception.Message }
        if ($null -eq $acl) {
            if ($Sid) { return @() }
            return @("the access list of '$Path', which could not be read ($why)")
        }
    }
    try { $entries = @(Get-DaclEntry -Acl $acl) } catch {
        # Fails closed: a list that cannot be read in full is not a clean one. With -Sid there is
        # then nothing this can name to remove, so it returns none; every -Sid caller reads the list
        # back without -Sid afterwards, and that read-back refuses.
        if ($Sid) { return @() }
        return @("an access list this installer could not read in full ($($_.Exception.Message))")
    }
    foreach ($entry in $entries) {
        if ($entry.Kind -ne "plain") {
            if (-not $Sid) {
                $what = if ($entry.Allow) { "allow" } else { "deny" }
                # The SID too: a localized host prints a group's name in its own language.
                $found += ("$($entry.Name) [$($entry.Sid)] ($what entry of kind $($entry.Kind), " +
                    "which this installer cannot remove or judge)")
            }
            continue
        }
        if (-not $entry.Allow) { continue }
        if (($allowed -notcontains $entry.Sid) -and ($allowed -notcontains $entry.Name)) {
            $found += if ($Sid) { $entry.Sid } else { $entry.Name }
        }
    }
    return ($found | Select-Object -Unique)
}

function Get-DaclEntry {
    <#
      The entries of the access list $Acl, read from its security descriptor's binary form, one
      object each: Sid, Name (the account's name, else its SID), Allow ($false for a deny), Kind
      ("plain", "callback", "object", "other" for any other type, or "null" for a descriptor with
      no access list, below), Mask (the access mask, unsigned; -1 when it cannot be read),
      Inherited, InheritOnly and FilesInherit.

      NOT .Access (vault BACKLOG #8387). .Access holds only the entries .NET turns into a
      FileSystemAccessRule, so an object entry such as (OA;;FA;<guid>;;BU) is not in it, yet Windows
      grants what it says: a review measured a Users member listing, writing and reading a directory
      through one. GetSecurityDescriptorBinaryForm keeps object and callback entries (measured on
      Windows PowerShell 5.1 and PowerShell 7). It is .NET's re-serialization of the list Get-Acl
      read, so an entry .NET drops when it reads the list, if there is any such kind, is not here
      either. The branch for a descriptor with no access list, which lets everyone in, fails closed
      in case .NET ever returns one.
    #>
    param([Parameter(Mandatory)][System.Security.AccessControl.FileSystemSecurity]$Acl)
    $raw = [System.Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl) {
        return @([pscustomobject]@{ Sid = "S-1-1-0"; Name = "Everyone (no access list at all)"; Allow = $true
                Kind = "null"; Mask = -1; Inherited = $false; InheritOnly = $false; FilesInherit = $true })
    }
    # AceType and AceFlags are byte enums, and Windows PowerShell 5.1 throws "Specified cast is not
    # valid" on -band between them (measured), so both are read as integers.
    $t = [System.Security.AccessControl.AceType]
    $plain = @([int]$t::AccessAllowed, [int]$t::AccessDenied)
    $callback = @([int]$t::AccessAllowedCallback, [int]$t::AccessDeniedCallback)
    $object = @([int]$t::AccessAllowedObject, [int]$t::AccessDeniedObject,
        [int]$t::AccessAllowedCallbackObject, [int]$t::AccessDeniedCallbackObject)
    $denies = @([int]$t::AccessDenied, [int]$t::AccessDeniedCallback, [int]$t::AccessDeniedObject,
        [int]$t::AccessDeniedCallbackObject)
    $f = [System.Security.AccessControl.AceFlags]
    foreach ($ace in $raw.DiscretionaryAcl) {
        $type = [int]$ace.AceType
        $aceFlags = [int]$ace.AceFlags
        $kind = "other"
        if ($plain -contains $type) { $kind = "plain" }
        elseif ($callback -contains $type) { $kind = "callback" }
        elseif ($object -contains $type) { $kind = "object" }
        $sid = ""
        $name = "an entry of type $($ace.AceType)"
        # A type .NET does not know carries no mask it can read, so it counts as every right.
        $mask = -1
        if ($ace -is [System.Security.AccessControl.KnownAce]) {
            $sid = $ace.SecurityIdentifier.Value
            # AccessMask is a signed int: GENERIC_READ reads as negative, so it is made unsigned.
            $mask = [int64]$ace.AccessMask
            if ($mask -lt 0) { $mask += 4294967296 }
            $name = $sid
            try { $name = $ace.SecurityIdentifier.Translate([Security.Principal.NTAccount]).Value } catch { }
        }
        [pscustomobject]@{
            Sid = $sid; Name = $name; Kind = $kind; Mask = $mask
            # An unknown type counts as an allow, so it is never read as harmless.
            Allow = ($denies -notcontains $type)
            Inherited = [bool]($aceFlags -band [int]$f::Inherited)
            InheritOnly = [bool]($aceFlags -band [int]$f::InheritOnly)
            FilesInherit = [bool]($aceFlags -band [int]$f::ObjectInherit)
        }
    }
}

function Get-ReparsePointAncestor {
    <#
      The nearest folder above $Path, below its volume root, that is a junction, a link or a mounted
      volume, or "" when there is none. A folder above that cannot be read is named too: it cannot
      be shown not to be one. A folder that does not exist yet is skipped; the caller creates it.

      A JUNCTION ABOVE THE SECRETS DIRECTORY MOVES IT. Get-LockPathProblem reads only the path itself,
      so 'C:\ProgramData\MF\secrets' under a junctioned 'C:\ProgramData\MF' would be made and locked
      wherever the junction points, and whoever controls the junction controls where the service's
      secrets live.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $dir = Split-Path -Parent $Path
    while ($dir -and (Split-Path -Parent $dir)) {
        $item = $null
        $absent = $false
        try { $item = Get-Item -LiteralPath $dir -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $absent = $true }
        catch { }
        if (-not $item -and -not $absent) { return "'$dir' above it could not be read" }
        if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            return "'$dir' above it is a junction, a link or a mounted volume"
        }
        $dir = Split-Path -Parent $dir
    }
    return ""
}

function ConvertTo-EngineStripped {
    <#
      $Value with the characters Python's str.strip() removes taken off both ends, as the engine
      does before it reads MEFOR_SECRETS_DIRECTORY. String.Trim() is not that: it keeps U+001C to
      U+001F, which str.strip() removes.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    return $Value -replace '^[\s\x1c-\x1f]+|[\s\x1c-\x1f]+$', ''
}

function Get-OtherServiceNamingPath {
    <#
      The names of the services, other than $ServiceName, whose NSSM environment names as $Name the
      directory $Path, a folder inside it, or a folder it sits inside, compared by Get-PathContainment
      and ignoring case, or names an absolute value ConvertTo-ComparablePath cannot read, which cannot
      be compared. Empty when none does. A spelling ConvertTo-ComparablePath leaves apart is not
      recognised, and a service whose Parameters key cannot be read is skipped: at least some
      protected Windows services deny administrators that read, and none of them is an NSSM service.

      A SECOND SERVICE ON THE SAME -DataDir GETS THE SAME DEFAULT secrets directory, and
      Set-SecretsDirAcl tries to remove every Allow entry Get-Acl lists but its own service's and
      the two admin ones, and its read-back refuses a listed one that survives. So adopting the
      directory would strip the first service's read, and sharing it would let each service read
      the other's secrets. The installer refuses instead.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Path,
        [string]$ServicesKey = "HKLM:\SYSTEM\CurrentControlSet\Services")
    $found = @()
    foreach ($svc in @(Get-ChildItem -LiteralPath $ServicesKey -ErrorAction Stop)) {
        if ($svc.PSChildName -eq $ServiceName) { continue }
        $params = Get-Item -LiteralPath (Join-Path $svc.PSPath "Parameters") -ErrorAction SilentlyContinue
        if (-not $params) { continue }
        $named = Get-EnvironmentListValue -List $params.GetValue('AppEnvironmentExtra', $null) -Name $Name
        # Trimmed because the engine strips the value before reading it, so a leading space still
        # names a directory. The engine refuses a relative value, so only an absolute one names one.
        if ($named) { $named = ConvertTo-EngineStripped $named }
        if (-not $named -or ($named -notmatch '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])')) { continue }
        # The same directory, or one inside the other: the lockdown of either reaches the other.
        # A value .NET cannot read here, such as a path over 260 characters on Windows PowerShell
        # 5.1, may still name a directory that overlaps, so it counts as one rather than a miss:
        # Get-PathContainment answers "unread" for it, which is not "outside".
        if ((Get-PathContainment -Path $named -Root $Path) -ne "outside" -or
                (Get-PathContainment -Path $Path -Root $named) -ne "outside") {
            $found += $svc.PSChildName
        }
    }
    return $found
}

function New-RestrictedDirectory {
    <#
      Create the folder $Path in one step with its final protection: owner $OwnerSid, inheritance
      off, and SYSTEM and Administrators full control inherited by the files in it. Its parent must
      already exist. Throws when the folder it finds afterwards is not the one it asked for.

      ONE STEP, NOT NEW-ITEM THEN ICACLS (vault BACKLOG #2595 slice C). A folder New-Item makes under
      ProgramData inherits Users' right to create files in it, and its owner is whatever the host's
      default-owner policy says, until the access list is replaced. A local user can drop a file in
      during that window, and the file keeps the user's own access list. Made with its security
      descriptor, the folder is never open.

      CreateDirectory succeeds on a folder that is already there, so someone who made the path first
      would hand this call their folder. The owner and the protection are read back to catch that.
      $OwnerSid is a parameter so the unelevated tests can make a folder they own.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$OwnerSid = "S-1-5-32-544",
        [string]$What = "the secrets directory")
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner([Security.Principal.SecurityIdentifier]$OwnerSid)
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            [Security.Principal.SecurityIdentifier]$sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::ObjectInherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    # .NET Framework (Windows PowerShell 5.1) has the overload; .NET (PowerShell 7) moved it to an
    # extension method.
    $overload = [System.IO.Directory].GetMethod('CreateDirectory',
        [type[]]@([string], [System.Security.AccessControl.DirectorySecurity]))
    if ($overload) { [void][System.IO.Directory]::CreateDirectory($Path, $sec) }
    else { [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($Path)), $sec) }
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $OwnerSid -or -not $acl.AreAccessRulesProtected) {
        # A custody directory, or any folder holding a key file or one that cannot be listed, may
        # hold a store's only key, so its refusal never says remove (vault BACKLOG #3411).
        $keyHeld = try {
            [bool]@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop |
                    Where-Object { $_.Name -in @("master.key", "handoff.key") }).Count
        } catch { $true }
        $remedy = if ($What -eq "the custody directory" -or $keyHeld) {
            "Check who made it. Leave every key file in it where it is, and delete nothing: a " +
                "master.key or handoff.key there may be the only copy of a store's key on this " +
                "host. Then follow docs/SERVICE.md 'When a refusal names master.key or handoff.key'."
        } else { "Remove it, check who made it, and re-run the installer." }
        throw ("'$Path' was there before this install made it (its owner is $owner), so it is not " +
            "the restricted folder the install asked for. $remedy")
    }
    # Read again after the create, as Set-SecretsDirAcl does: a folder above may have become a
    # junction since the preflight judged the path.
    $above = Get-ReparsePointAncestor -Path $Path
    if ($above) { throw "'$Path' cannot be ${What}: $above." }
}

function Set-SecretsDirAcl {
    <#
      Restrict the secrets directory (vault BACKLOG #2595 slice C, ADR 0214): Administrators as the
      owner, inheritance off, SYSTEM and Administrators full control, the service account read, each
      inherited by the files in it.

      THE OWNER GOES FIRST. An individual owner keeps WRITE_DAC whatever the list says
      (Set-AdminOnlyAcl says when New-Item leaves one), so someone who made the folder could put an
      entry back between the list being replaced and the owner being changed.

      THE ACCOUNT'S GRANT IS ADDED, NEVER REPLACED. An existing directory may give a dedicated engine
      account more than read, for the Vault Agent sink route docs/CONFIGURATION.md describes, and a
      rerun must not take that away. Inheritance comes off, so a grant the directory inherited goes.
      Every plain Allow entry for another account is targeted for removal, by SID, so an APPLICATION
      PACKAGE AUTHORITY one, whose name icacls refuses, goes too (icacls /remove:g removes grants
      only, so an explicit Deny entry stays): none is offered one, and anyone may have made the
      folder first under ProgramData. The read-back reads the descriptor's binary form
      (Get-DaclEntry, vault BACKLOG #8387) and refuses every object, conditional (callback) or other
      entry that is not a plain allow or deny, whoever it names, the service account's own
      included, since none of them is removed. It refuses, too, a plain deny entry on the directory
      that takes a right a read of it, or of a file made in it, needs, whoever it names: one for the
      account, or for a group it is in, which is not read here, would keep the service from its
      secrets. A file's own list is not read here.

      THROWS WHEN THE RESULT IS NOT RESTRICTED. Each step runs whatever the one before it did, so one
      failure does not leave a broad entry standing; then the owner and the list are read back, and
      anything left over is a refusal, not a warning. The engine refuses only the known broad groups
      at start, so an entry for some other account would go unnoticed there and could read every
      secret in the directory.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Account)
    $remedy = "Restrict it as docs/CONFIGURATION.md 'The secrets directory' shows, and re-run the installer."
    # Read again here, not only when -SecretsDir was judged: icacls follows a junction to its
    # target, and the path, or a folder above it, may have become one since.
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw ("The secrets directory '$Path' is no longer a plain folder, so its access list was not " +
            "changed. Check what is at that path, and re-run the installer.")
    }
    $above = Get-ReparsePointAncestor -Path $Path
    if ($above) {
        throw ("The secrets directory '$Path' was not restricted: $above. Check what is at that path, " +
            "and re-run the installer.")
    }
    $problems = @()
    $denyRefusal = ""
    & icacls $Path /setowner "*S-1-5-32-544" | Out-Null
    if ($LASTEXITCODE -ne 0) { $problems += "Administrators could not be made its owner (icacls exit $LASTEXITCODE)" }
    & icacls $Path /inheritance:r /grant:r "*S-1-5-18:(OI)F" "*S-1-5-32-544:(OI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $problems += "inheritance could not be turned off with SYSTEM and Administrators granted (icacls exit $LASTEXITCODE)"
    }
    if ($Account) {
        & icacls $Path /grant "${Account}:(OI)RX" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $problems += ("'$Account' could not be granted read (icacls exit $LASTEXITCODE), so the " +
                "service could not read the directory")
        }
    }
    # The same well-known broad set Set-SecureDataDirAcl removes, for the reasons it gives.
    $broad = Get-WellKnownBroadSids
    & icacls $Path /remove:g @broad | Out-Null
    # No other account is offered a grant here (docs/CONFIGURATION.md), and a folder made under
    # ProgramData may have been made by any local user first. So every other plain Allow entry is
    # targeted, by SID; one that survives /remove:g, and every entry that is not plain, is refused
    # by the read-back.
    foreach ($holder in @(Get-BroadAclResidue -Path $Path -Account $Account -Sid)) {
        & icacls $Path /remove:g "*$holder" | Out-Null
    }
    # The read-back is the verdict. The list is read here first, so its owner and inheritance are
    # read from the same copy, and an unread one is a problem.
    try {
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne "S-1-5-32-544" -and $owner -ne "S-1-5-18") { $problems += "its owner is still $owner" }
        if (-not $acl.AreAccessRulesProtected) { $problems += "it still inherits entries from the folder above" }
        $residue = @(Get-BroadAclResidue -Path $Path -Account $Account -Acl $acl)
        if ($residue) {
            $problems += "it still grants access to, or carries an entry the installer cannot judge for: $($residue -join ', ')"
        }
        # A plain deny on the directory that takes a right a read open asks for, from the directory
        # or from the files made in it (one that is not plain is in the residue). An inherit-only
        # one that only folders inherit reaches neither, since the directory holds files only. A
        # read open asks for FILE_GENERIC_READ (0x120089: read data, extended attributes and
        # attributes, READ_CONTROL and SYNCHRONIZE), so a deny of any of those bits blocks it. The
        # generic bits are mapped as a file maps them first: GENERIC_READ to 0x120089,
        # GENERIC_WRITE to 0x120116, GENERIC_EXECUTE to 0x1200A0 and GENERIC_ALL to 0x1F01FF, each
        # of which shares READ_CONTROL and SYNCHRONIZE with a read.
        $denied = @(Get-DaclEntry -Acl $acl | Where-Object {
                $_.Kind -eq "plain" -and -not $_.Allow -and (-not $_.InheritOnly -or $_.FilesInherit) } |
            Where-Object {
                $m = $_.Mask
                if ($m -band [int64]2147483648) { $m = $m -bor 0x120089 }
                if ($m -band [int64]0x40000000) { $m = $m -bor 0x120116 }
                if ($m -band [int64]0x20000000) { $m = $m -bor 0x1200A0 }
                if ($m -band [int64]0x10000000) { $m = $m -bor 0x1F01FF }
                [bool]($m -band 0x120089) })
        # Its own message, apart from $problems: a deny keeps the service out and lets nobody in,
        # so the "not restricted" refusal below would be false for it. The remedy names each
        # holder by SID, since icacls refuses some names, such as APPLICATION PACKAGE AUTHORITY's.
        if ($denied) {
            $who = @($denied | ForEach-Object {
                    "$($_.Name) [$($_.Sid)] (access mask 0x$('{0:X}' -f $_.Mask))" } | Select-Object -Unique)
            $sids = @($denied | ForEach-Object { "*$($_.Sid)" } | Select-Object -Unique)
            $denyRefusal = ("a deny entry on it for $($who -join ', ') takes a right that a read of " +
                "it, or of a file made in it, needs, so the service may be unable to read its " +
                "secrets. Remove it with the command on the next line, then re-run the installer:" +
                "`nicacls ""$Path"" /remove:d $($sids -join ' ')")
        }
        # The account's own read, read back by SID: a spelling of the account that does not
        # translate would have made its grant look like residue, and the loop above removed it.
        $accountSid = $null
        if ($Account) {
            try { $accountSid = ([Security.Principal.NTAccount]$Account).Translate([Security.Principal.SecurityIdentifier]).Value }
            catch [System.Security.Principal.IdentityNotMappedException] {
                $problems += "'$Account' does not resolve to an account, so its read could not be checked"
            }
        }
        if ($accountSid) {
            $read = [System.Security.AccessControl.FileSystemRights]::ReadData
            $held = @($acl.Access | Where-Object {
                    $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                    ($_.FileSystemRights -band $read) -eq $read -and
                    $(try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $accountSid }
                        catch { $false }) })
            if (-not $held) { $problems += "'$Account' holds no read on it, so the service could not read it" }
        }
    } catch {
        $problems += "its access list could not be read back ($($_.Exception.Message))"
    }
    if ($problems) {
        $also = if ($denyRefusal) { " Also, $denyRefusal" } else { "" }
        throw ("The secrets directory '$Path' is not restricted: $($problems -join '; '). Anyone it " +
            "still lets in could read the service's secrets. $remedy$also")
    }
    if ($denyRefusal) {
        throw "The secrets directory '$Path' is restricted, but $denyRefusal"
    }
}

function Get-SecretsDirRefusalConsequence {
    <#
      What the caller's Disabled line says after Set-SecretsDirAcl refused with $Message. A refusal
      for a deny entry alone ("is restricted, but a deny entry") lets nobody in, so saying the
      secrets directory is one others can read would be false there (vault BACKLOG #8387).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message)
    if ($Message -match "(?s)^The secrets directory '.*' is restricted, but a deny entry") {
        return "it does not start while a deny entry on its secrets directory may keep it from reading its secrets"
    }
    # Anything it cannot classify, an empty message included, keeps the line every other
    # refusal gets.
    return "it cannot start with a secrets directory others can read"
}

function Get-SecretsDirRefusalText {
    <#
      What the installer throws after Set-SecretsDirAcl refused with $Message: the message, then,
      on a line of its own, what Disable-RefusedService did. The message can end with an icacls
      command on its own line, so nothing goes after the command on that line, in any shape.

      THE SERVICE IS DISABLED WHATEVER THE CLASSIFIER DOES. Get-SecretsDirRefusalConsequence only
      words the Disabled line; if it throws, the line every other refusal gets is used, and
      Disable-RefusedService still runs. A refusal disables the service; if disabling fails,
      Disable-RefusedService's sentence warns of it, and the service can still start.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Message,
        [Parameter(Mandatory)][string]$ServiceName)
    $consequence = "it cannot start with a secrets directory others can read"
    try { $consequence = Get-SecretsDirRefusalConsequence -Message $Message }
    catch { Write-Warning "The secrets directory refusal could not be classified ($($_.Exception.Message))." }
    return "$Message`n$(Disable-RefusedService -ServiceName $ServiceName -Consequence $consequence)"
}

function Get-SecretsDirHeldProblem {
    <#
      Why the secrets directory this install just made cannot be used because it already holds
      something, or "" when it is empty (vault BACKLOG #2595 slice C). The directory is made
      restricted, so this is the last check that nothing reached it first. The engine reads every
      file in the directory as a setting, so a planted file would be read as a secret the operator
      never set.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $held = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)
    if ($held.Count -eq 0) { return "" }
    # A key file there may be a store's only key (vault BACKLOG #3411), so no remove is said then.
    $keys = @($held | Where-Object { $_.Name -in @("master.key", "handoff.key") })
    if ($keys) {
        return ("it holds $($held.Count) item(s) the installer did not put there, among them " +
            "'$($keys[0].Name)', which may be the only copy of a store's key on this host. Leave " +
            "every key file in it where it is, and delete nothing; check who wrote them, and follow " +
            "docs/SERVICE.md 'When a refusal names master.key or handoff.key'")
    }
    return ("it holds $($held.Count) item(s) the installer did not put there, such as " +
        "'$($held[0].Name)'. Remove the directory, check who wrote them, and re-run the installer; " +
        "after the install create or copy each file in, never move one: a moved file keeps its " +
        "old access list")
}

function Get-CustodyGrantProblem {
    <#
      Why the access list $Acl does not give the account $AccountSid exactly what the custody
      directory grants it, or "" when it does (vault BACKLOG #3411, ADR 0214's 2026-11-22
      amendment): read and add-file on the directory itself, inherited by nothing. At least a right
      beyond those, an allow entry that files or folders inside inherit, a missing read or add-file,
      and any deny entry that applies to the directory itself, whoever it names, are problems.

      WHY ADD-FILE AND NOTHING MORE. The service's first start writes its own key file, master.key,
      into this directory, so it must add a file there. It deletes the handoff through the handle it
      read it with, which the handoff's own access list allows, so it needs no right to delete a file
      in the directory, or to change the directory's list.
    #>
    param([Parameter(Mandatory)][System.Security.AccessControl.FileSystemSecurity]$Acl,
        [Parameter(Mandatory)][string]$AccountSid)
    $rights = [System.Security.AccessControl.FileSystemRights]
    $read = $rights::ReadAndExecute
    $add = $rights::CreateFiles
    $allowed = [int64]($read -bor $add -bor $rights::Synchronize)
    $held = [int64]0
    foreach ($rule in @($Acl.Access)) {
        $sid = try { $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
               catch { "$($rule.IdentityReference)" }
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
            # A deny is read before an allow, and one for a group the account is in, such as
            # Users, binds it as one for the account does. Which groups it is in is not read here,
            # so any deny that applies to the directory itself is refused.
            if (-not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {
                return "a deny entry for $($rule.IdentityReference) applies to the directory ($($rule.FileSystemRights))"
            }
            continue
        }
        if ($sid -ne $AccountSid) { continue }
        if ($rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]::None) {
            return "an entry for it is inherited by what the directory holds ($($rule.FileSystemRights))"
        }
        $mask = [int64]$rule.FileSystemRights
        if ($mask -band -bnot $allowed) {
            return "it holds $($rule.FileSystemRights), more than read and add-file"
        }
        $held = $held -bor $mask
    }
    if (($held -band [int64]$read) -ne [int64]$read) { return "it cannot read the directory" }
    if (($held -band [int64]$add) -ne [int64]$add) { return "it cannot add a file to the directory" }
    return ""
}

function Get-CustodyDirProblem {
    <#
      Why $Path cannot be this install's custody directory, or "" when it can (vault BACKLOG #3411).
      The secrets directory's rules, with $Holds and $NotWithin as the caller builds them. A
      directory that already exists is accepted only when the service names it ($Named) and its
      owner is one of $AcceptedOwners, Administrators or SYSTEM, as each install sets; any other
      is refused, not adopted, as the secrets directory is, and the refusal never says to remove
      it, since it may hold a store's only key. $AcceptedOwners is a parameter so the unelevated
      tests can accept a folder they own.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ServiceName,
        [switch]$Named, [string[]]$Holds = @(), [string[]]$NotWithin = @(),
        [string[]]$AcceptedOwners = @("S-1-5-32-544", "S-1-5-18"))
    if (Test-Path -LiteralPath $Path -PathType Leaf) { return "it is a file" }
    $problem = Get-LockPathProblem -Path $Path -Holds $Holds -NotWithin $NotWithin -OnlyFolders @() -AllowMissing
    if (-not $problem) { $problem = Get-ReparsePointAncestor -Path $Path }
    if ($problem) { return $problem }
    # Another service's custody or secrets directory: the lockdown here would strip its grants.
    $sharers = @(foreach ($name in @("MEFOR_CUSTODY_DIRECTORY", "MEFOR_SECRETS_DIRECTORY")) {
            Get-OtherServiceNamingPath -ServiceName $ServiceName -Name $name -Path $Path })
    if ($sharers) {
        return ("the service(s) $(@($sharers | Select-Object -Unique) -join ', ') name it, a folder " +
            "inside it, a folder around it, or a path this installer cannot compare with it, as their " +
            "custody or secrets directory, and the lockdown here could reach theirs. Pass -CustodyDir " +
            "with a folder for this service")
    }
    if (-not (Test-Path -LiteralPath $Path)) { return "" }
    if (-not $Named) {
        # What it holds decides the text: an empty folder is not said to hold a key. A listing that
        # fails reads as one $null item, never as empty.
        $held = @(try { Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop } catch { $null })
        if ($held.Count -eq 0) {
            return ("it already exists, holds nothing, and the service does not name it, so it is " +
                "not a folder this install made. Check who made it, and follow docs/SERVICE.md 'When a refusal names master.key or handoff.key'")
        }
        $what = if ($null -eq $held[0]) { "could not be listed, so it may hold master.key or handoff.key" }
                else { "holds $($held.Count) item(s), such as '$($held[0].Name)'" }
        return ("it already exists, the service does not name it, and it $what. Leave every key " +
            "file in it where it is, and delete nothing: master.key or handoff.key there may be " +
            "the only copy of a store's key on this host. Follow docs/SERVICE.md 'When a refusal names master.key or handoff.key'")
    }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($AcceptedOwners -notcontains $owner) {
        return ("the service names it, but its owner is now $owner, not the Administrators each " +
            "install sets, so it may not be the folder the install made. Check who made it")
    }
    return ""
}

function Remove-CustodyDirMadeHere {
    <#
      Remove the custody directory $Path when this run made it ($MadeHere) and it still holds
      nothing, so a re-run, which refuses a directory the service does not name, can make it
      again (vault BACKLOG #3411). A directory this run did not make, or one that holds anything,
      is never touched. Returns what it did, for the refusal that follows.
    #>
    param([Parameter(Mandatory)][string]$Path, [switch]$MadeHere)
    if (-not $MadeHere) { return "" }
    $held = @(try { Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop } catch { "unread" })
    if ($held.Count -ne 0) { return "" }
    try { Remove-Item -LiteralPath $Path -ErrorAction Stop } catch { return "" }
    return " This run made '$Path' and it held nothing, so it was removed."
}

function Set-CustodyDirAcl {
    <#
      Restrict the custody directory (vault BACKLOG #3411, ADR 0214's 2026-11-22 amendment):
      Administrators as the owner, inheritance off, SYSTEM and Administrators full control inherited
      by the files in it, and the service account read and add-file on the directory alone
      (Get-CustodyGrantProblem says why no more). The engine applies the secrets directory's check
      to it at start.

      THE ACCOUNT'S GRANT IS REPLACED, unlike the secrets directory's: no route needs more, so a
      rerun takes back a wider plain grant. Every plain entry for another account, and every
      explicit plain deny, is targeted for removal, by SID, so an APPLICATION PACKAGE AUTHORITY one
      goes too. The read-back reads the descriptor's binary form (Get-DaclEntry, through
      Get-BroadAclResidue, vault BACKLOG #8387) and refuses every object, conditional or other
      entry that is not a plain allow or deny, whoever it names, the account's own included. The
      owner goes first, for the reason Set-SecretsDirAcl gives. Throws when the result is not that.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Account)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw ("The custody directory '$Path' is no longer a plain folder, so its access list was not " +
            "changed. Check what is at that path, and re-run the installer.")
    }
    $above = Get-ReparsePointAncestor -Path $Path
    if ($above) {
        throw ("The custody directory '$Path' was not restricted: $above. Check what is at that path, " +
            "and re-run the installer.")
    }
    $problems = @()
    & icacls $Path /setowner "*S-1-5-32-544" | Out-Null
    if ($LASTEXITCODE -ne 0) { $problems += "Administrators could not be made its owner (icacls exit $LASTEXITCODE)" }
    & icacls $Path /inheritance:r /grant:r "*S-1-5-18:(OI)F" "*S-1-5-32-544:(OI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $problems += "inheritance could not be turned off with SYSTEM and Administrators granted (icacls exit $LASTEXITCODE)"
    }
    # A deny for the account, or for a group it is in, would outrank its grant, and /grant:r and
    # /remove:g leave every deny in place, so each explicit plain one is targeted, by SID. One that
    # is not plain survives and the read-back refuses it; of the plain ones it refuses a survivor
    # that applies to the directory itself, and not an inherit-only one.
    $denied = @(try { Get-DaclEntry -Acl (Get-Acl -LiteralPath $Path) } catch { @() }) | Where-Object {
        $_.Kind -eq "plain" -and -not $_.Allow -and -not $_.Inherited }
    foreach ($holder in @($denied | ForEach-Object { $_.Sid } | Select-Object -Unique)) {
        & icacls $Path /remove:d "*$holder" | Out-Null
    }
    # /grant:r replaces only an entry with the same inheritance flags, so every plain allow entry for
    # the account goes first; a conditional one survives, and the read-back refuses it.
    & icacls $Path /remove:g $Account | Out-Null
    # No inheritance flag: the grant is on the directory, and the key files carry their own lists.
    & icacls $Path /grant:r "${Account}:(RX,WD)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $problems += "'$Account' could not be granted read and add-file (icacls exit $LASTEXITCODE)"
    }
    $broad = Get-WellKnownBroadSids
    & icacls $Path /remove:g @broad | Out-Null
    foreach ($holder in @(Get-BroadAclResidue -Path $Path -Account $Account -Sid)) {
        & icacls $Path /remove:g "*$holder" | Out-Null
    }
    try {
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne "S-1-5-32-544" -and $owner -ne "S-1-5-18") { $problems += "its owner is still $owner" }
        if (-not $acl.AreAccessRulesProtected) { $problems += "it still inherits entries from the folder above" }
        $residue = @(Get-BroadAclResidue -Path $Path -Account $Account -Acl $acl)
        if ($residue) {
            $problems += "it still grants access to, or carries an entry the installer cannot judge for: $($residue -join ', ')"
        }
        $accountSid = $null
        try { $accountSid = ([Security.Principal.NTAccount]$Account).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch [System.Security.Principal.IdentityNotMappedException] {
            $problems += "'$Account' does not resolve to an account, so its grant could not be checked"
        }
        if ($accountSid) {
            $grant = Get-CustodyGrantProblem -Acl $acl -AccountSid $accountSid
            if ($grant) { $problems += "'$Account': $grant" }
        }
    } catch {
        $problems += "its access list could not be read back ($($_.Exception.Message))"
    }
    if ($problems) {
        throw ("The custody directory '$Path' is not restricted as the host key provider needs: " +
            "$($problems -join '; '). The service's first start writes its store key file there. " +
            "Check the directory's access list.")
    }
}

function Get-MergedEnvironmentList {
    <#
      $Existing, an NSSM environment list of NAME=value entries, with every entry for $Name replaced
      by one NAME=$Value at the end. Windows variable names ignore case, so the match does too. Every
      other entry is kept, in order: this installer adds one variable and owns no other.
    #>
    param([AllowNull()][string[]]$Existing, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Value)
    $kept = @($Existing | Where-Object { $_ -and -not (Test-EnvironmentEntryNames -Entry $_ -Name $Name) })
    return [string[]](@($kept) + "$Name=$Value")
}

function Test-EnvironmentEntryNames {
    <# Does the NSSM environment entry $Entry (NAME=value) set $Name? Names ignore case, as on Windows. #>
    param([Parameter(Mandatory)][string]$Entry, [Parameter(Mandatory)][string]$Name)
    return $Entry.StartsWith("$Name=", [StringComparison]::OrdinalIgnoreCase)
}

function Get-EnvironmentListValue {
    <#
      The value of $Name in the NSSM environment list $List (NAME=value entries), or $null when no
      entry sets it. The last entry wins, as it does when NSSM builds the environment.
    #>
    param([AllowNull()][string[]]$List, [Parameter(Mandatory)][string]$Name)
    $entry = @($List | Where-Object { $_ -and (Test-EnvironmentEntryNames -Entry $_ -Name $Name) }) |
        Select-Object -Last 1
    if ($entry) { return $entry.Substring($Name.Length + 1) }
    return $null
}

function Get-RegisteredEnvironmentValue {
    <#
      The value of $Name in the service's NSSM environment (AppEnvironmentExtra), or $null when the
      service, the list or the entry is missing. The last entry wins, as it does when NSSM builds the
      environment.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Name)
    $key = Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters" `
        -ErrorAction SilentlyContinue
    if (-not $key) { return $null }
    return Get-EnvironmentListValue -List $key.GetValue('AppEnvironmentExtra', $null) -Name $Name
}

function Get-ServiceEnvironmentResidue {
    <#
      The variables an existing service's registration would keep across this reinstall, one
      "'NAME' in <list>" string each, never a value (BACKLOG #6310). Three lists: NSSM's
      AppEnvironmentExtra and AppEnvironment under the service key's Parameters, and the SCM's own
      Environment value on the service key. A rerun rewrites Application and AppParameters and none
      of these, so a MEFOR_* override or a secret set there earlier would outlive a reinstall
      reported as clean. Empty when $ServiceKey does not exist, as on a first install.

      MEFOR_SECRETS_DIRECTORY and MEFOR_CUSTODY_DIRECTORY in AppEnvironmentExtra are left out: this
      installer writes them itself, from what it checked. It writes the first on every run and the
      second only under the host key provider, so the installer reads a custody entry it will not
      rewrite itself, once the provider is known ($StaleCustodyDir). A list that is not text, or
      a key that cannot be read, is named as unread, never taken as empty. Only a variable's string
      starts with a quote ("'NAME' in <list>"); the installer refuses every other string, an
      unread list and an unnamed entry, even with -KeepServiceEnvironment. An entry with no name is
      named by its position, so no part of it is printed.
    #>
    param([Parameter(Mandatory)][string]$ServiceKey)
    $own = @("MEFOR_SECRETS_DIRECTORY", "MEFOR_CUSTODY_DIRECTORY")
    $key = $null
    try { $key = Get-Item -LiteralPath $ServiceKey -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return @() }
    catch { return @("the service's registry key could not be read ($($_.Exception.Message))") }
    $params = $null
    try { $params = Get-Item -LiteralPath (Join-Path $ServiceKey "Parameters") -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { $params = $null }
    catch { return @("the service's Parameters key could not be read ($($_.Exception.Message))") }
    $text = @([Microsoft.Win32.RegistryValueKind]::MultiString, [Microsoft.Win32.RegistryValueKind]::String,
        [Microsoft.Win32.RegistryValueKind]::ExpandString)
    $found = @()
    foreach ($list in @(
            @{ Key = $params; Value = "AppEnvironmentExtra"; Where = "AppEnvironmentExtra" },
            @{ Key = $params; Value = "AppEnvironment"; Where = "AppEnvironment" },
            @{ Key = $key; Value = "Environment"; Where = "the service's own Environment value" })) {
        if (-not $list.Key -or @($list.Key.GetValueNames()) -notcontains $list.Value) { continue }
        if ($text -notcontains $list.Key.GetValueKind($list.Value)) {
            $found += "$($list.Where) could not be read (it is not text)"
            continue
        }
        $entries = @($list.Key.GetValue($list.Value, $null, 'DoNotExpandEnvironmentNames'))
        for ($i = 0; $i -lt $entries.Count; $i++) {
            if (-not $entries[$i]) { continue }
            $name = ($entries[$i] -split '=', 2)[0]
            if (-not $name -or $entries[$i] -notmatch '=') {
                $found += "entry $($i + 1) in $($list.Where), which names no variable"
                continue
            }
            if ($list.Value -eq "AppEnvironmentExtra" -and $own -contains $name) { continue }
            $found += "'$name' in $($list.Where)"
        }
    }
    return @($found | Select-Object -Unique)
}

function Get-SettingsKeyProvider {
    <#
      The [store].key_provider the settings file $Path names, or $null when this reader finds none
      (vault BACKLOG #3411, key custody S3 slice B3c).

      READ AS TEXT. Running the install's interpreter would run its code from this elevated prompt,
      which the interpreter check below declines to do. So this reads at least a key_provider line in
      a [store] table, a top-level store.key_provider dotted key, and a one-line store inline table
      on a line with no triple quote, whose keys and values before key_provider hold no nested
      table and no escape, each key_provider holding a one-line basic or literal string with no
      escape. It follows strings, comments and array brackets from line to line, and reads a line
      as a header or a key only when the line starts outside a multi-line string and outside a
      multi-line array. A header it classifies names a table, or an array of tables, by bare keys
      and quoted keys with no escape. Any other line that starts with [ there ends the table before
      it, so a key under it is credited to no table. Names compare case-sensitively, as TOML's do.
      Other forms can misread: at least a value or a quoted key with an escape, and a triple-quoted
      value, are not read, and at least an inline table that spans lines (through a multi-line
      string or array value, or as TOML 1.1 allows) and a file that is not valid TOML can misread
      either way. The answer decides, at least, whether the installer refuses a shared account for
      the host provider, makes a custody directory and names it to the service, and accepts
      -CustodyDir. The engine applies its own key custody refusals at start whatever this returns.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $value = '(?:"(?<v>[^"\\]*)"|''(?<v>[^'']*)'')'
    $key = '(?:key_provider|"key_provider"|''key_provider'')'
    $store = '(?:store|"store"|''store'')'
    $tail = '\s*(?:#.*)?$'
    $part = '(?:[A-Za-z0-9_\-]+|"[^"\\]*"|''[^'']*'')'
    $header = '^[ \t]*(?<o>\[\[?)[ \t]*(?<k>' + $part + '(?:[ \t]*\.[ \t]*' + $part + ')*)[ \t]*(?<c>\]\]?)' + $tail
    # $null is the root table; a header names a string, the empty one of [""] included.
    $table = $null
    $found = $null
    $open = ""   # the multi-line string delimiter the lines before this one left open, or ""
    $depth = 0   # the array brackets the lines before this one left open, outside strings and comments
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $line = $line.TrimStart([char]0xFEFF)
        # A line that starts inside a multi-line string or array is part of a value, never a header
        # or a key, even one shaped like a header such as ["store"] or [[1]].
        $atTop = $open -eq "" -and $depth -eq 0
        $i = 0
        while ($i -lt $line.Length) {
            $c = $line[$i]
            if ($open) {
                if ($open -ceq '"""' -and $c -ceq [char]'\') { $i += 2; continue }
                if ($c -ceq $open[0]) {
                    $run = 0
                    while ($i + $run -lt $line.Length -and $line[$i + $run] -ceq $open[0]) { $run++ }
                    $i += $run
                    # Up to two quotes before the closing three are part of the string.
                    if ($run -ge 3) { $open = "" }
                    continue
                }
                $i++
                continue
            }
            if ($c -ceq [char]'#') { break }
            if ($c -ceq [char]'"' -or $c -ceq [char]"'") {
                $q = [string]$c
                if ($line.Substring($i).StartsWith($q * 3, [StringComparison]::Ordinal)) {
                    $open = $q * 3
                    $i += 3
                    continue
                }
                $i++
                while ($i -lt $line.Length -and $line[$i] -cne $c) {
                    if ($q -ceq '"' -and $line[$i] -ceq [char]'\') { $i++ }
                    $i++
                }
                $i++
                continue
            }
            if ($c -ceq [char]'[') { $depth++ }
            elseif ($c -ceq [char]']') { $depth = [Math]::Max(0, $depth - 1) }
            $i++
        }
        if (-not $atTop) { continue }
        if ($line -cmatch '^[ \t]*\[') {
            # A header line opens no array, whatever its brackets.
            $depth = 0
            $table = "?"
            if ($line -cmatch $header -and $Matches.o.Length -eq $Matches.c.Length) {
                if ($Matches.o.Length -eq 2) { $table = "[[]]" }
                else {
                    $table = ([regex]::Matches($Matches.k, $part) | ForEach-Object {
                        $_.Value -creplace '^["'']|["'']$', '' }) -join "."
                }
            }
            continue
        }
        # A [store] line; a top-level dotted key; a top-level one-line inline table on a line with no
        # triple quote, since this pattern would read a triple-quoted string as one-line ones.
        if (($table -ceq "store" -and $line -cmatch ('^\s*' + $key + '\s*=\s*' + $value + $tail)) -or
            ($null -eq $table -and $line -cmatch ('^\s*' + $store + '\s*\.\s*' + $key + '\s*=\s*' + $value + $tail)) -or
            ($null -eq $table -and $line -cnotmatch '"""|''''''' -and $line -cmatch ('^\s*' + $store +
                '\s*=\s*\{(?:(?:[^{}"''#]|"[^"\\]*"|''[^'']*'')*[,\s])?' + $key + '\s*=\s*' + $value))) {
            $found = $Matches.v
        }
    }
    return $found
}

function Get-HostCustodyAccountProblem {
    <#
      Why the service cannot run as the account this install would give it under
      [store].key_provider = 'host', or "" when this check finds no reason (vault BACKLOG #3411, key
      custody S3 slice B3c; Manager decision d20261105T144832834-1567f8). The host provider refuses
      at least SYSTEM, LOCAL SERVICE and NETWORK SERVICE as the engine account, so a service that runs
      as one of them refuses to start. This names them before anything acts. An explicit
      -ServiceAccount wins over -AllowLocalSystem, as it does when the account is set.
    #>
    param([string]$ServiceAccount, [switch]$AllowLocalSystem)
    if (-not $ServiceAccount) {
        if ($AllowLocalSystem) { return "-AllowLocalSystem would run the service as LocalSystem" }
        return ""
    }
    $shared = '^(\.\\)?LocalSystem$|^(NT AUTHORITY\\)?(SYSTEM|LocalService|NetworkService|LOCAL SERVICE|NETWORK SERVICE)$|^\*?S-1-5-(18|19|20)$'
    # By SID too, so a spelling the pattern misses still counts once the name resolves.
    $sid = try {
        ([Security.Principal.NTAccount]$ServiceAccount.Trim()).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch { "" }
    if ($ServiceAccount.Trim() -match $shared -or $sid -match '^S-1-5-(18|19|20)$') {
        return "-ServiceAccount '$ServiceAccount' is SYSTEM, LOCAL SERVICE or NETWORK SERVICE"
    }
    return ""
}

function Set-ServiceEnvironmentValue {
    <#
      Set one variable in the service's NSSM environment (AppEnvironmentExtra under its Parameters
      key), keeping the others. `nssm set ... AppEnvironmentExtra` replaces the whole list, which on
      a rerun would drop what an operator set there. The value is read back. Returns the value it
      replaced, or $null when there was none or it named the same path, case aside. Throws when the
      read-back differs.

      Only a path goes through here: the Parameters key is readable by local users, which is why the
      secrets this directory holds must not be in it (vault BACKLOG #2595).
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Value)
    $keyPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters"
    $existing = (Get-Item -LiteralPath $keyPath -ErrorAction Stop).GetValue('AppEnvironmentExtra', $null)
    $previous = Get-EnvironmentListValue -List $existing -Name $Name
    $merged = Get-MergedEnvironmentList -Existing $existing -Name $Name -Value $Value
    Set-ItemProperty -LiteralPath $keyPath -Name 'AppEnvironmentExtra' -Value $merged -Type MultiString -ErrorAction Stop
    $stored = @((Get-Item -LiteralPath $keyPath -ErrorAction Stop).GetValue('AppEnvironmentExtra', $null))
    if ($stored -cnotcontains "$Name=$Value") {
        throw "The service's environment does not hold $Name=$Value after it was written."
    }
    if ($previous -and ($previous.TrimEnd('\') -ne $Value.TrimEnd('\'))) { return $previous }
    return $null
}

function Set-ConfigReadAcl {
    <#
      Grant the least-privilege service account READ+EXECUTE on the config directory so it can load the
      Connection/Router/Handler modules and any DPAPI-protected key file under it (WP-11d, ASVS 13.2.2/
      16.4.2). Additive (no /inheritance:r): the config dir usually lives in the repo, so we don't strip
      the developer's own access - we only add the account's read. Without this grant a non-LocalSystem
      account often can't read -Config and the service fails to start. Best-effort: warns, never aborts.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Account)
    & icacls $Path /grant:r "${Account}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning ("Could not grant '$Account' read on the config dir '$Path' (icacls exit " +
            "$LASTEXITCODE); grant it manually so the service can load config (docs/SERVICE.md).")
    }
}

function Set-SecureConfigAcl {
    <#
      Lock the config directory down to SYSTEM + Administrators (+ the service account, RX), STRIPPING
      inherited ACEs (/inheritance:r), and set its OWNER to Administrators. The in-process source-trust
      guard (SEC-003) refuses to load any config dir/module a broad/low-privilege principal can write,
      so this brings the on-disk ACL into line with what the runtime enforces - inherited write/modify
      ACEs (e.g. from a parent profile or ProgramData) are removed. Opt-in via -LockConfigDir because
      the config dir often lives in a repo where stripping inheritance is surprising. Mirrors
      Set-SecureDataDirAcl: well-known SIDs (non-English Windows), best-effort (warn, never abort).

      THE OWNER STEP IS NOT COSMETIC (ADR 0036 Amendment A, BACKLOG #1647). The guard vets the OWNER
      as well as the DACL, because an owner holds WRITE_DAC implicitly and can rewrite the executed
      .py whatever the ACEs say. A DACL-only lockdown therefore does NOT clear the guard: the dir
      keeps the owner it was created with - typically the individual operator who made it - and the
      runtime membership lookup is local-only and sees DIRECT members, so an operator whose admin
      rights arrive through a nested domain group is refused. Without this step the shipped installer
      could not produce a config dir that loads, and the only remaining cure would be
      MEFOR_ALLOW_INSECURE_CONFIG_SOURCE, which disables the whole control.

      RETURNS WHAT THE READ-BACK FOUND, one string per problem, and nothing when the tree is locked
      (BACKLOG #5562). `/inheritance:r /grant:r` is not a lockdown on its own, for the reason
      Set-SecureDataDirAcl gives: an EXPLICIT ACE for a principal it does not name survives it, and so
      does every child whose own DACL carries a grant or has inheritance turned off. The guard vets
      the directory and each *.py, so the caller prints the lockdown line only when this returns
      nothing.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Account)
    # Read again here, not only when -Config was judged: the path, or a folder above it, may have
    # become a junction or link since, and the walk below would then list and change what it points
    # at. Measured: a single-item icacls call reset a symbolic link's target but not a junction's,
    # and a `/T` walk went through a junction.
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        return "'$Path' is no longer a plain folder, so it was not locked"
    }
    $above = Get-ReparsePointAncestor -Path $Path
    if ($above) { return "'$Path' was not locked: $above" }
    # icacls does not take '.\name'; the host's own name does the same job, as in Get-WriteGrantProblem.
    if ($Account) { $Account = $Account -replace '^\.\\', "$([Environment]::MachineName)\" }
    # The owner first, as the walk below does for each item: an owner holds WRITE_DAC, so a root
    # whose DACL leaves Administrators out can still be locked. Each item below gets its owner in
    # Reset-ConfigTreeAcl's walk, not through `/setowner /T`, which follows a junction out of the
    # tree as `/reset /T` does. The guard evaluates each *.py's owner on its own, so the walk sets
    # and reads back every one, and one it could not set (an open editor, an AV scan) is returned.
    & icacls $Path /setowner "*S-1-5-32-544" | Out-Null
    # *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators. Full control, inherited (OI)(CI) by children.
    $grants = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    # Service account: read+execute only (it loads, never writes, config) - matches the runtime guard,
    # which treats a non-owner/non-admin WRITE grant as a refusal but allows read/execute.
    if ($Account) { $grants += "${Account}:(OI)(CI)RX" }
    & icacls $Path /inheritance:r /grant:r @grants | Out-Null
    if ($LASTEXITCODE -ne 0) {
        # Stop here. The walk resets each child to inherit from this folder, so running it over a
        # folder that was not locked would widen a child that was tighter than it.
        return ("'$Path' could not be locked (icacls exit $LASTEXITCODE), so nothing below it was " +
            "changed")
    }
    $problems = @()
    # The explicit broad ACEs the grant above left standing, as Set-SecureDataDirAcl removes them.
    # Whatever this set misses is named by the read-back below.
    $broad = Get-WellKnownBroadSids
    & icacls $Path /remove:g @broad | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $problems += "the broad entries on '$Path' could not be removed (icacls exit $LASTEXITCODE)"
    }
    $problems += @(Reset-ConfigTreeAcl -Path $Path -Account $Account)
    return $problems
}

function Reset-ConfigTreeAcl {
    <#
      Make Administrators the owner of everything below $Path and reset its DACL so it holds only what
      it inherits from $Path, then read $Path and each item back. Returns one string per problem,
      nothing when the tree is locked. A problem is at least: $Path still inheriting, lacking
      $Account's read or carrying a deny entry, an owner other than Administrators or SYSTEM, an
      entry for anyone but SYSTEM, Administrators and $Account, a DACL that could not be reset or
      read, a link the listing shows as one, or a file reparse point whose link type cannot be
      read. An entry a child only inherits is named once, where it comes from.

      THE WALK IS DONE HERE, NOT WITH `icacls /T`. Measured: `icacls <dir>\* /reset /T /C` reset a
      file in a junction's target outside <dir>, with /L or without. So each item is set on its own,
      and an item the listing shows as a junction, symbolic link or folder reparse point (a mounted
      volume) is neither changed nor entered, and is named instead: what it points at was not locked, and the guard may still load
      a module through it. A queued folder is read again before it is listed, in case it has become
      one since. A FILE REPARSE POINT WHOSE LINK TYPE READS EMPTY OR CANNOT BE READ is skipped and
      named too, failing closed: the item's own DACL can hide a symbolic link's type (a deny of
      SYNCHRONIZE or read on it, measured). That includes a cloud-file placeholder, whose link type
      reads empty. Every other item
      is changed with /L, so the change lands on the item itself and is not followed through a link.

      A HARD-LINKED FILE keeps its own entries and is named. Its other names, perhaps outside
      $Path, share its DACL, and the entries it inherits still follow $Path, as any change to the
      folder that holds it would make them. Get-FileLinkState reads the name count, and a file whose
      count it cannot read is skipped and named too, rather than taken as having one name.

      A WRITE GRANT FOR $Account BELOW $Path IS DROPPED TO READ by the reset, and named in a warning:
      a folder a connection writes to does not belong in a config dir the guard executes from.
    #>
    param([Parameter(Mandatory)][string]$Path, [string]$Account)
    $accountSid = $null
    if ($Account) {
        try {
            $accountSid = ([Security.Principal.NTAccount]$Account).Translate(
                [Security.Principal.SecurityIdentifier]).Value
        } catch { }
    }
    $rights = [System.Security.AccessControl.FileSystemRights]
    $writeMask = [int]($rights::WriteData -bor $rights::AppendData -bor $rights::Delete) -bor 0x10000000 -bor 0x40000000
    $isLink = {
        param($Entry)
        ($Entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
            ($Entry.PSIsContainer -or "$($Entry.LinkType)" -in @("Junction", "SymbolicLink"))
    }
    # Fail closed on a file reparse point whose link type reads empty or throws. LinkType opens the
    # item, and the item's own DACL can refuse that (a deny of SYNCHRONIZE or read on a symbolic
    # link empties it, measured), which would let a link through $isLink. The ReparsePoint bit comes
    # from the directory listing and needs no open.
    $isUnreadReparse = {
        param($Entry)
        if ($Entry.PSIsContainer -or -not ($Entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            return $false
        }
        $type = $null
        try { $type = "$($Entry.LinkType)" } catch { return $true }
        -not $type
    }
    $readBack = {
        param([string]$Item)
        $acl = $null
        try { $acl = Get-Acl -LiteralPath $Item -ErrorAction Stop } catch { }
        if ($null -eq $acl) { return "the DACL of '$Item' could not be read back" }
        $owner = $null
        try { $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { }
        if ($owner -notin @("S-1-5-32-544", "S-1-5-18")) { "'$Item' is owned by $($acl.Owner), not Administrators" }
        if ($Item -eq $Path) {
            if (-not $acl.AreAccessRulesProtected) { "'$Item' still inherits entries from the folder above" }
            $deny = @($acl.Access | Where-Object { $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny })
            if ($deny) { "'$Item' carries deny entries for: $(($deny | ForEach-Object { "$($_.IdentityReference)" }) -join ', ')" }
            if ($accountSid) {
                $read = [System.Security.AccessControl.FileSystemRights]::ReadData
                $reads = @($acl.Access | Where-Object {
                        $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                        ([int]$_.FileSystemRights -band [int]$read) -and
                        $(try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $accountSid }
                          catch { $false }) })
                if (-not $reads) { "'$Item' gives '$Account' no read, so the service could not load its config" }
            }
        } elseif (-not @(try { @(Get-DaclEntry -Acl $acl | Where-Object { -not $_.Inherited }) }
                    catch { "unread" })) {
            # Everything here came down from a folder already read back; naming it again on every
            # file would bury the one place to fix it. Read from the raw descriptor, so an explicit
            # object entry, which .Access leaves out, is not taken for nothing (vault BACKLOG #8387).
            return
        }
        $residue = @(Get-BroadAclResidue -Path $Item -Account $Account -Acl $acl)
        if ($residue) {
            "'$Item' still grants access to, or carries an entry the installer cannot judge for: $($residue -join ', ')"
        }
    }
    $problems = @(& $readBack $Path)
    # Stop before the walk when the root itself is not locked: each child is reset to inherit from
    # it, so a root that still grants another account access, or still inherits, would pass that
    # access down to children that were tighter than it.
    $rootAcl = $null
    try { $rootAcl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { }
    if ((-not $rootAcl) -or (-not $rootAcl.AreAccessRulesProtected) -or
            @(Get-BroadAclResidue -Path $Path -Account $Account -Acl $rootAcl).Count -gt 0) {
        return @($problems) + "nothing below '$Path' was changed, because '$Path' itself is not locked"
    }
    $narrowed = @()
    $pending = New-Object System.Collections.Generic.Queue[string]
    $pending.Enqueue($Path)
    while ($pending.Count -gt 0) {
        $dir = $pending.Dequeue()
        if ($dir -ne $Path) {
            $again = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
            if (-not $again -or (& $isLink $again)) {
                $problems += "'$dir' changed while it was being locked, so nothing in it was"
                continue
            }
        }
        try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) } catch {
            $problems += "the contents of '$dir' could not be listed ($($_.Exception.Message))"
            continue
        }
        foreach ($child in $children) {
            $item = $child.FullName
            if (& $isLink $child) {
                $problems += "'$item' is a junction, a link or a mounted folder, so what it points at was not locked"
                continue
            }
            if (& $isUnreadReparse $child) {
                $problems += ("'$item' is a reparse point whose link type could not be read, so it was " +
                    "not changed, and what it may point at was not locked")
                continue
            }
            # Get-FileLinkState, not LinkType alone: an empty LinkType is what an unread file shows
            # too, and such a file is skipped and named rather than reset (BACKLOG #6309).
            if (-not $child.PSIsContainer) {
                $linkState = Get-FileLinkState -Path $item
                if ($linkState -eq "absent") { continue }
                if ($linkState -eq "hardlink") {
                    $problems += ("'$item' has a hard link, so its own entries, which every name of it " +
                        "shares, were not reset")
                    continue
                }
                if ($linkState -ne "single") {
                    $problems += ("how many names '$item' has could not be read, so its own entries, " +
                        "which another name may share, were not reset")
                    continue
                }
            }
            # Owner first: a child whose DACL leaves Administrators out can be reset only by its owner.
            # /L here and on /reset below, so a link that reaches this point despite the checks above
            # is changed itself, never followed to a target perhaps outside $Path. On a file that is
            # not a link, /L changes nothing (measured).
            & icacls $item /L /setowner "*S-1-5-32-544" | Out-Null
            if ($accountSid) {
                $held = @((Get-Acl -LiteralPath $item -ErrorAction SilentlyContinue).Access | Where-Object {
                        -not $_.IsInherited -and
                        $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                        ([int]$_.FileSystemRights -band $writeMask) -and
                        $(try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $accountSid }
                          catch { $false }) })
                if ($held) { $narrowed += "'$item'" }
            }
            & icacls $item /L /reset | Out-Null
            if ($LASTEXITCODE -ne 0) { $problems += "the DACL of '$item' could not be reset (icacls exit $LASTEXITCODE)" }
            $problems += @(& $readBack $item)
            if ($child.PSIsContainer) { $pending.Enqueue($item) }
        }
    }
    if ($narrowed) {
        Write-Warning ("-LockConfigDir took write away from '$Account' on " + ($narrowed -join ", ") +
            ": everything in the config dir now gives it read only. If a connection writes there, " +
            "move that folder out of the config dir and grant the account Modify on it.")
    }
    return $problems
}

function Get-ConfigLinkCountProblem {
    <#
      Why -LockConfigDir must not lock $Path, or "" when it may: a file below $Path whose name count
      Get-FileLinkState cannot read. Read before anything acts. Reset-ConfigTreeAcl resets only a
      file it reads as having one name, so such a file would keep its own entries, a broad one
      included, under an install that went on; the install refuses instead, naming the file, the
      cause with fsutil's exit code, and the remedy.

      Apart from a name ending in a dot or a space, refused below, the walk skips, without naming
      them, what Reset-ConfigTreeAcl skips and names before it reads a count: a junction, a symbolic link, a folder reparse point (a mounted folder), and a file
      reparse point whose link type reads empty or cannot be read; none is read or entered. A file
      gone since the listing is skipped, and a file with a second name is left to that walk. A
      folder this walk cannot list is refused too, since the files in it cannot be read here: the
      lock takes a folder's owner before it lists it, so a file in it whose own access list leaves
      Administrators out would be reached unread and skipped. A folder gone since its parent was
      listed is skipped.

      A file, folder or link below $Path whose name ends in a dot or a space is refused, as
      Get-DataDirProblem refuses one, before its count is read and before the walk would enter it.
      Windows tools drop the trailing dot or space, so the lock could skip such a folder and leave
      its contents unlocked, or read, and reset, such a file as one with the trimmed name in its
      place. The remedy is a rename, and no command is printed for it.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $fsutil = Join-Path ([Environment]::SystemDirectory) "fsutil.exe"
    # Windows tools drop a trailing dot or space from a name, so a command naming such an item would
    # act on another one: when its read fails, its remedy is a rename.
    $renameRemedy = ("A part of its path ends in a dot or a space, which Windows tools read as a " +
        "different name, so it cannot be read by name and no command is given: rename or remove it " +
        "with a tool that takes the exact name, and re-run")
    # The grant changes the item under every name it has, as any change to a hard link does. The
    # lock resets a file it then reads as one name to what the config dir grants; a file it reads as
    # hard-linked keeps that owner and grant, and is named. takeown forces the owner, which icacls
    # /setowner does not. The grant is quoted, or PowerShell runs (R), the Invoke-History alias.
    $readRemedy = {
        param([string]$Item, [string]$Rights)
        $literal = ConvertTo-PowerShellLiteral $Item
        ("Keep the config directory on a local NTFS volume, which is the only kind fsutil reads. An " +
            "item whose access list leaves Administrators out reads the same: make Administrators its " +
            "owner and let them read it, elevated, with these commands, which change it under every " +
            "name it has. Each is single-quoted, so a dollar sign in the path is not expanded when " +
            "pasted. Neither clears a deny entry on the item. An explicit deny entry can block the " +
            "read: after takeown, remove it with icacls /remove:d and the account it names, then " +
            "grant. An inherited deny entry is not removed by icacls /remove:d. The commands:`n" +
            "    takeown /F $literal /A`n" +
            "    icacls $literal /L /grant '*S-1-5-32-544:$Rights'`n")
    }
    $pending = New-Object System.Collections.Generic.Queue[string]
    $pending.Enqueue($Path)
    while ($pending.Count -gt 0) {
        $dir = $pending.Dequeue()
        $children = $null
        try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        catch {
            $why = $_.Exception.Message
            # Inherited, so the files in the folder that inherit become readable too.
            $remedy = if (Test-PathSegmentDotOrSpace $dir) { $renameRemedy } else {
                (& $readRemedy $dir "(OI)(CI)(R)") + "Then re-run"
            }
            return ("the contents of '$dir' could not be listed ($why), so the name count of each file " +
                "in it could not be read. $remedy")
        }
        foreach ($child in $children) {
            # Only the last part is tested: each folder below $Path was tested here before the walk
            # entered it. Tested before the skips below, so a link so named is refused too.
            if (Test-PathSegmentDotOrSpace ([System.IO.Path]::GetFileName($child.FullName))) {
                return ("'$($child.FullName)' ends in a dot or a space. Windows tools read such a " +
                    "name as a different item, so the lockdown could skip it or reset another item " +
                    "in its place, and no command is given for it: rename or remove it with a tool " +
                    "that takes the exact name, and re-run. If it is a junction or a link, remove " +
                    "the link itself, never what it points to, and never with Remove-Item -Recurse")
            }
            if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                # Reset-ConfigTreeAcl's own skips: a folder reparse point, a link, and a file whose
                # link type reads empty or throws. Any other file reparse point is read like a file.
                if ($child.PSIsContainer) { continue }
                $type = $null
                try { $type = "$($child.LinkType)" } catch { continue }
                if (-not $type -or $type -in @("Junction", "SymbolicLink")) { continue }
            } elseif ($child.PSIsContainer) {
                $pending.Enqueue($child.FullName)
                continue
            }
            if ((Get-FileLinkState -Path $child.FullName) -ne "unread") { continue }
            # Read again for its exit code, which Get-FileLinkState does not return. Continue, so a
            # line fsutil writes to stderr is not turned into a terminating error under the
            # script's Stop, as Windows PowerShell 5.1 can.
            $cause = try {
                & {
                    # A child scope, so the script's Stop is back in force once it ends.
                    $ErrorActionPreference = "Continue"
                    $global:LASTEXITCODE = $null
                    & $fsutil hardlink list $child.FullName 2>$null | Out-Null
                    if ($global:LASTEXITCODE -eq 0) {
                        ("fsutil hardlink list failed or listed no name on the first read, and exited 0 " +
                            "when read again")
                    } else { "fsutil hardlink list exited $($global:LASTEXITCODE)" }
                }
            } catch { "fsutil hardlink list could not be run ($($_.Exception.Message))" }
            $remedy = if (Test-PathSegmentDotOrSpace $child.FullName) { $renameRemedy } else {
                (& $readRemedy $child.FullName "(R)") + "Check that this command then reads it:`n" +
                    "    fsutil hardlink list $(ConvertTo-PowerShellLiteral $child.FullName)`n" +
                    "Then re-run"
            }
            return ("how many names '$($child.FullName)' has could not be read ($cause), so its access " +
                "list, which another name may share, could not be reset with the rest. $remedy")
        }
    }
    return ""
}

function Get-CrashDumpImageName {
    <#
      The image names whose WER behaviour must be suppressed (ADR 0152 Phase 0): the interpreter the
      service runs. That is the process that holds the PHI heap, and so the one WER would dump. A
      virtual environment's python.exe starts the base interpreter as a child, and both carry this
      one name. The console-script launcher is no longer named: the service does not run it (vault
      BACKLOG #2701), and the keys are machine-wide by image name.
    #>
    param([Parameter(Mandatory)][string]$PythonExe)
    return @([IO.Path]::GetFileName($PythonExe))
}

# --- the service launch: the interpreter, isolated (vault BACKLOG #2701, #2700) ------------------------
# The service runs `python.exe <options> -m messagefoundry serve ...`, not the console-script
# launcher, because a launcher cannot pass an option to the interpreter it starts. What each option
# does is in docs/SERVICE.md, "The service launch". Two things are particular to this script:
#
#   - `-m` would search the working directory first, and that is AppDirectory, the install root. -I
#     keeps it off the import path.
#   - A MEFOR_* variable set through AppEnvironmentExtra still reaches the engine. -I ignores only
#     the interpreter's own PYTHON* variables.
#
# The second option is spelled with HYPHENS: the interpreter accepts the underscore spelling and
# ignores it. tests/test_isolated_launch.py holds this line to the engine's own list of options
# (messagefoundry/startupcode.py), and the Windows service smoke leg reads the result off the
# running service.
$EngineInterpreterOptions = "-I -X disable-remote-debug"

function Get-EngineInterpreter {
    <#
      The python.exe of the install the launcher $AppExe belongs to, or "" when none is found.

      A virtual environment keeps both in one Scripts folder. A system-wide install keeps the
      launcher in <prefix>\Scripts and the interpreter in <prefix>. Nothing else is guessed: a
      launcher found anywhere else (a `pip install --user` copy, a tool shim) has no interpreter this
      can name, and the caller refuses and asks for -PythonExe.
    #>
    param([Parameter(Mandatory)][string]$AppExe)
    $scripts = Split-Path -Parent $AppExe
    $candidates = @((Join-Path $scripts "python.exe"))
    $prefix = Split-Path -Parent $scripts
    if ($prefix) { $candidates += (Join-Path $prefix "python.exe") }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return ""
}

function Set-CrashDumpSuppression {
    <#
      Reduce Windows Error Reporting crash-dump exposure for the given image names, machine-wide
      (ADR 0152 Phase 0). Two INDEPENDENT registry surfaces, because neither one alone is sufficient:

        1. ExcludedApplications\<image> = 1  - keeps WER from reporting/queueing faults for the image.
        2. LocalDumps\<image>               - LocalDumps is evaluated SEPARATELY from the exclusion list
                                              and from every process-local WerSetFlags flag, so an
                                              excluded image still gets a local dump if LocalDumps is
                                              configured.

      LOCALDUMPS IS ONLY EVER *NARROWED*, NEVER TURNED ON. WER local dump collection is OPT-IN: if the
      LocalDumps key does not exist, no local dumps are collected for anything on this host. Creating
      LocalDumps\<image> where the parent key was absent would therefore CONFIGURE per-image dump
      collection where none existed - a switch called -SuppressCrashDumps that plausibly ENABLES PHI
      dumps is worse than shipping nothing. So the per-image override is written ONLY when a LocalDumps
      configuration already exists; otherwise the host is already in the state we want and we say so.

      When it IS written, the override is DumpType=0 + CustomDumpFlags=0 (MiniDumpNormal - no heap,
      which is the PHI-relevant part) so a host configured for full dumps stops writing the engine's
      heap. DumpCount=0 is set as well, but note Microsoft documents DumpCount as "the maximum number
      of dump files in the folder", NOT as a disable switch - 0 is not a documented "off", and this
      has NOT been verified on a real box. Treat the whole per-image override as a REDUCTION (no heap),
      never as an elimination: a MiniDumpNormal still carries thread stacks. To eliminate local dumps,
      remove the host's LocalDumps configuration.

      RESIDUAL we cannot close here: a postmortem debugger registered under AeDebug attaches ahead of
      WER entirely. If this host has one, dumps remain possible regardless of these keys.

      Best-effort: warns and continues on failure, never aborts the install.
    #>
    param([Parameter(Mandatory)][string[]]$ImageNames)
    $werRoot = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting"
    $localDumpsRoot = Join-Path $werRoot "LocalDumps"
    # Probed ONCE, before any write, so our own per-image key can never be mistaken for pre-existing
    # host configuration on the second image in the loop.
    $localDumpsConfigured = Test-Path $localDumpsRoot
    foreach ($image in $ImageNames) {
        try {
            $excluded = Join-Path $werRoot "ExcludedApplications"
            if (-not (Test-Path $excluded)) { New-Item -Path $excluded -Force | Out-Null }
            New-ItemProperty -Path $excluded -Name $image -Value 1 -PropertyType DWord -Force | Out-Null

            if ($localDumpsConfigured) {
                $localDumps = Join-Path $localDumpsRoot $image
                if (-not (Test-Path $localDumps)) { New-Item -Path $localDumps -Force | Out-Null }
                New-ItemProperty -Path $localDumps -Name "DumpCount" -Value 0 -PropertyType DWord -Force | Out-Null
                New-ItemProperty -Path $localDumps -Name "DumpType" -Value 0 -PropertyType DWord -Force | Out-Null
                New-ItemProperty -Path $localDumps -Name "CustomDumpFlags" -Value 0 -PropertyType DWord -Force | Out-Null
                Write-Host ("  Dumps  : WER reporting excluded for image '$image'; this host HAS " +
                    "LocalDumps configured, so its per-image dump was narrowed to a heap-free " +
                    "MiniDumpNormal (a reduction, not an elimination).")
            }
            else {
                Write-Host ("  Dumps  : WER reporting excluded for image '$image'; LocalDumps is not " +
                    "configured on this host, so no local dumps are collected and NOTHING was written " +
                    "under LocalDumps (creating it would have switched collection ON).")
            }
        } catch {
            Write-Warning ("Could not suppress WER crash dumps for image '$image' " +
                "($($_.Exception.Message)). A crash dump of the engine would contain plaintext PHI " +
                "(docs/PHI.md); configure it manually under '$werRoot' or accept the exposure.")
        }
    }
    Write-Warning ("WER crash-dump suppression is set by IMAGE NAME and is machine-wide: it affects " +
        "every process of these names on this host, a postmortem debugger registered under AeDebug " +
        "still bypasses it, and these keys PERSIST after uninstall-service.ps1 (deliberately - " +
        "silently re-enabling PHI dumps on uninstall would be the more surprising default). Remove " +
        "them by hand under '$werRoot' if you want the host's original WER behaviour back. This is " +
        "memory HYGIENE and moves ASVS 11.7.1 by ZERO - it keeps plaintext PHI out of a fault report " +
        "on disk, it does not encrypt memory in use. See " +
        "docs/adr/0152-in-use-data-protection-for-phi-platform-memory-encryption-attestation-" +
        "asvs-11-7-1.md.")
}

function Test-LooksLikeGmsa {
    <#
      A group Managed Service Account (gMSA / sMSA) logs on with a name ending in '$' and NO password
      (the domain rotates its secret). We treat a -ServiceAccount ending in '$' as a (g)MSA candidate for
      the AD preflight, EXCEPT the built-in NT AUTHORITY / NT SERVICE virtual accounts (which also take
      no password but are not domain-managed and have no Test-ADServiceAccount story).
    #>
    param([string]$Account)
    if (-not $Account) { return $false }
    if ($Account -notmatch '\$\s*$') { return $false }
    if ($Account -match '^(NT AUTHORITY|NT SERVICE)\\') { return $false }
    return $true
}

function Test-GmsaInstalled {
    <#
      OPTIONAL gMSA preflight (#99): verify the gMSA is installed + usable on THIS host via
      Test-ADServiceAccount (RSAT ActiveDirectory module). DEGRADES GRACEFULLY: on a non-domain / RSAT-
      less box the cmdlet is absent, so we skip with a clear message rather than hard-failing (dev boxes,
      CI). A reachable-but-not-installed gMSA warns and points at Install-ADServiceAccount. Best-effort:
      it never aborts the install (the service registration below is the source of truth).
    #>
    param([Parameter(Mandatory)][string]$Account)
    $cmd = Get-Command Test-ADServiceAccount -ErrorAction SilentlyContinue
    if (-not $cmd) {
        Write-Host ("  gMSA   : skipping preflight for '$Account' - the RSAT ActiveDirectory module " +
            "(Test-ADServiceAccount) is not available on this host (non-domain / dev box). Ensure the " +
            "gMSA is installed on the target server with Install-ADServiceAccount before starting.")
        return
    }
    # Test-ADServiceAccount takes the SAM account name WITHOUT the domain prefix or trailing '$'.
    $sam = ($Account -replace '^.*\\', '') -replace '\$\s*$', ''
    try {
        if (Test-ADServiceAccount -Identity $sam) {
            Write-Host "  gMSA   : Test-ADServiceAccount '$sam' -> OK (installed + usable on this host)." -ForegroundColor Green
        } else {
            Write-Warning ("gMSA '$sam' is NOT usable on this host (Test-ADServiceAccount returned " +
                "false). Install it first:  Install-ADServiceAccount -Identity $sam  (the host's " +
                "computer account must be a member of the gMSA's PrincipalsAllowedToRetrieveManagedPassword " +
                "group). See docs/DEPLOY-SERVER-DB.md.")
        }
    } catch {
        Write-Warning ("gMSA preflight for '$sam' could not run ($($_.Exception.Message)); verify with " +
            "Test-ADServiceAccount / Install-ADServiceAccount manually. Continuing.")
    }
}

function New-SeceditWorkDirectory {
    <#
      Make a new folder for the secedit files of Set-ServiceLogonRight (install-service.ps1) or
      Remove-ServiceLogonRight (uninstall-service.ps1), and return its path. It is made in one step
      with its final security: owner $OwnerSid, inheritance off, and full control for SYSTEM,
      Administrators and the owner only. Throws when that cannot be shown. A folder found at the path
      afterwards is left where it is, because a failed read-back cannot tell this run's folder from
      one someone made first.

      THE TWO SCRIPTS SHARE NO FILE, so each carries this function, byte for byte, and
      tests/test_service_install_manifest.py fails when the two copies differ.

      NOT IN THE USER'S TEMP (BACKLOG #5563). Both scripts run elevated, but the user's TEMP
      belongs to the user, and a process of that user at medium integrity holds FILE_DELETE_CHILD
      there. With it, the process can rename any folder in it, whatever that folder's own DACL says,
      and put its own folder in its place with a policy file of its choosing. So the default parent is
      the Windows folder's Temp. The Windows folder is asked of the system, not read from
      $env:SystemRoot: the user can set that variable for their own processes.

      WHAT IS CHECKED, before anything is made, and nothing more. The parent must be a folder, and
      neither it nor any folder above it, up to the root, may be a reparse point. On each of those
      folders the owner must be SYSTEM, Administrators, TrustedInstaller or $OwnerSid, and no allow
      entry that applies to that folder itself may give anyone else delete, delete-child, a DACL
      change, ownership or GENERIC_ALL; OWNER RIGHTS counts as that folder's owner and CREATOR
      OWNER is not judged. Conditional (callback) access entries are not read. A parent that fails, or that has a folder above it that fails, is
      refused. The folders above the parent are walked by name.

      $Parent, $OwnerSid and $CheckedUpTo are parameters so the unelevated tests can make a folder
      they own. $CheckedUpTo ends the walk at that folder, which must be the parent or a folder
      above it; a user's own profile folders can grant full control to an app's capability SID, so
      the tests stop at their own temporary folder. No caller in either script passes it.
    #>
    param([string]$Parent, [string]$OwnerSid = "S-1-5-32-544", [string]$CheckedUpTo)
    if (-not $Parent) { $Parent = Join-Path ([Environment]::GetFolderPath("Windows")) "Temp" }
    # CREATOR OWNER (S-1-3-0) matches no one outside an inherited entry, so it is listed here.
    $trusted = @(
        "S-1-5-18", "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",   # TrustedInstaller
        "S-1-3-0", $OwnerSid)
    $item = Get-Item -LiteralPath $Parent -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "'$Parent' is not a plain folder"
    }
    # Who could move a folder made here away: whoever can rename it out of the parent, and whoever
    # can rename the parent, or any folder above it, with it inside (BACKLOG #8239 item 13). So each
    # folder from the parent up to the root is judged: its owner (WRITE_DAC grants the rest), and
    # anyone that folder itself gives delete, delete-child, a DACL change, ownership or GENERIC_ALL.
    # Inherit-only entries apply to what is made inside, not to the folder. OWNER RIGHTS (S-1-3-4)
    # names the folder's owner, so the owner arm judges it.
    $rights = [System.Security.AccessControl.FileSystemRights]
    $renameMask = [int]($rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
        $rights::ChangePermissions -bor $rights::TakeOwnership) -bor 0x10000000
    $open = @()
    $stop = if ($CheckedUpTo) { (Get-Item -LiteralPath $CheckedUpTo -Force -ErrorAction Stop).FullName.TrimEnd('\') }
    for ($dir = $item; $dir; $dir = $dir.Parent) {
        # A junction or link above the parent would make this walk judge the wrong folders.
        if ($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "'$Parent' sits under '$($dir.FullName)', a reparse point"
        }
        $acl = Get-Acl -LiteralPath $dir.FullName -ErrorAction Stop
        $judged = $trusted
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($trusted -notcontains $owner) { $open += "'$($dir.FullName)' $owner (owner)" }
        else { $judged = @($trusted) + @("S-1-3-4") }
        # Read as SIDs, so no rule needs a name lookup.
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if (([int]$rule.FileSystemRights -band $renameMask) -eq 0) { continue }
            $sid = $rule.IdentityReference.Value
            if ($judged -notcontains $sid) { $open += "'$($dir.FullName)' $sid ($($rule.FileSystemRights))" }
        }
        if ($stop -and $dir.FullName.TrimEnd('\') -eq $stop) { break }
    }
    # Past the root without meeting $CheckedUpTo: it named no folder on this path.
    if ($stop -and -not $dir) { throw "'$CheckedUpTo' is not '$Parent' or a folder above it" }
    if ($open) {
        throw ("'$Parent' lets another account rename a folder made in it, or a folder above it: " +
            (($open | Select-Object -Unique) -join ', '))
    }
    $path = Join-Path $Parent ("mefor-secedit-" + [guid]::NewGuid().ToString("N"))
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetOwner([Security.Principal.SecurityIdentifier]$OwnerSid)
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544", $OwnerSid) | Select-Object -Unique) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            [Security.Principal.SecurityIdentifier]$sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    # .NET Framework (Windows PowerShell 5.1) has the overload; .NET (PowerShell 7) moved it to an
    # extension method. As in install-service.ps1's New-RestrictedDirectory.
    $overload = [System.IO.Directory].GetMethod('CreateDirectory',
        [type[]]@([string], [System.Security.AccessControl.DirectorySecurity]))
    if ($overload) { [void][System.IO.Directory]::CreateDirectory($path, $sec) }
    else { [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo($path)), $sec) }
    # CreateDirectory succeeds on a folder already there, so what is there is read back. A folder
    # someone else made first is left alone, never deleted: it is not this run's.
    $made = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    $back = Get-Acl -LiteralPath $path -ErrorAction Stop
    if (($made.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
            $back.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $OwnerSid -or
            -not $back.AreAccessRulesProtected) {
        throw "'$path' was there before this run made it, so it is not the private folder asked for"
    }
    return $path
}

function Set-ServiceLogonRight {
    <#
      Grant the SeServiceLogonRight ("Log on as a service") user right to $Account via the LOCAL security
      policy (#99). Setting the account (Set-ServiceAccount) does NOT grant this right the way the SCM UI
      does, so a gMSA / dedicated account otherwise fails to start with error 1069. Implemented with the
      built-in secedit (no extra module): export USER_RIGHTS, append the account SID to
      SeServiceLogonRight if missing, re-import. Best-effort: resolves the SID, warns and returns on any
      failure, never aborts the install (an operator can grant it via secpol.msc / Group Policy instead).

      THE TWO SECEDIT FILES LIVE IN A FOLDER ONLY ADMINISTRATORS CAN CHANGE (BACKLOG #5563). They sat
      at fixed names in the user's TEMP, where a process of the same user at medium integrity could
      rewrite the policy between the export and the import, and the import applies every user right
      in it, not only this one. New-SeceditWorkDirectory says where the folder goes and why.
    #>
    param([Parameter(Mandatory)][string]$Account)
    try {
        $sid = ([Security.Principal.NTAccount]$Account).Translate(
            [Security.Principal.SecurityIdentifier]).Value
    } catch {
        Write-Warning ("Could not resolve '$Account' to a SID to grant 'Log on as a service' " +
            "($($_.Exception.Message)); grant SeServiceLogonRight manually (secpol.msc -> Local " +
            "Policies -> User Rights Assignment) or the service will fail to start with error 1069.")
        return
    }
    try { $work = New-SeceditWorkDirectory } catch {
        Write-Warning ("A private folder for the secedit files could not be made ($($_.Exception.Message)), " +
            "so 'Log on as a service' was NOT granted to '$Account'. Grant SeServiceLogonRight manually " +
            "(secpol.msc -> Local Policies -> User Rights Assignment) or the service will fail to start " +
            "with error 1069.")
        return
    }
    $inf = Join-Path $work "grant.inf"
    $sdb = Join-Path $work "grant.sdb"
    try {
        # A native command that never ran leaves $LASTEXITCODE as it was, often 0 from an earlier
        # call, so it is cleared first and $null read as "did not run".
        $outcome = {
            if ($null -eq $global:LASTEXITCODE) { "did not run (it left no exit code)" }
            else { "failed (exit $global:LASTEXITCODE)" }
        }
        $global:LASTEXITCODE = $null
        & secedit /export /areas USER_RIGHTS /cfg $inf | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $inf)) {
            Write-Warning ("secedit export $(& $outcome); grant 'Log on as a service' to " +
                "'$Account' manually.")
            return
        }
        $lines = @(Get-Content -LiteralPath $inf)
        $at = -1
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^\s*SeServiceLogonRight\s*=') { $at = $i; break }
        }
        if ($at -ge 0) {
            # Compare against exact SID tokens, not a raw substring: a SID that is a string prefix of an
            # already-granted SID (RID 110 vs 1100) would false-positive under -match and skip the grant,
            # so the service could fail to start (error 1069). Split the value on ',' and match each
            # trimmed entry exactly (secedit writes most holders in the leading-'*' form). Blank tokens are
            # dropped, so an empty row or a stray comma writes no empty holder (BACKLOG #5401).
            $value = $lines[$at] -replace '^\s*SeServiceLogonRight\s*=', ''
            $holders = @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            # An exported row can hold an account NAME rather than the '*SID' form (BACKLOG #5401), so
            # a name is resolved and its SID compared too; read by SID alone, a held name re-adds it.
            # SID tokens, and the account's own name as given, are compared first, so either needs no
            # lookup. A name that maps to no account is not this account. uninstall-service.ps1's
            # Remove-ServiceLogonRight matches a holder the same ways, where the unresolved own-name
            # match matters most, because there the account may no longer translate.
            $held = @($holders | Where-Object { $_ -eq ("*" + $sid) -or $_ -eq $sid -or $_ -eq $Account })
            if (-not $held) {
                # A lookup that fails with anything other than IdentityNotMappedException, a trust
                # failure for example, is not "not this account". It is not counted as held either,
                # since a missed grant fails the service with error 1069: the SID is added, and the
                # warning says the row may then name the account twice. An unreachable domain is
                # not shown to land here: LSA may report its names as not mapped. The loop stops at
                # the first match, so later names cost no lookup.
                $unread = @()
                foreach ($name in @($holders | Where-Object { -not $_.StartsWith('*') })) {
                    try {
                        $nameSid = ([Security.Principal.NTAccount]$name).Translate(
                            [Security.Principal.SecurityIdentifier]).Value
                    } catch [System.Security.Principal.IdentityNotMappedException] {
                        $nameSid = $null
                    } catch {
                        $unread += "'$name' ($($_.Exception.Message))"
                        continue
                    }
                    if ($nameSid -eq $sid) { $held = @($name); break }
                }
                if (-not $held -and $unread) {
                    Write-Warning ("Could not look up the 'Log on as a service' holder(s) " +
                        "$($unread -join ', '), so whether one of them is '$Account' is unknown. " +
                        "The account's SID will be added anyway; if one of them is '$Account', the " +
                        "row would then name it twice.")
                }
            }
            if ($held) {
                Write-Host "  Right  : '$Account' already holds SeServiceLogonRight (Log on as a service)."
                return
            }
            # Only the row read is rewritten, as plain text rather than a -replace replacement, so a
            # '$' in a held account name is written as itself.
            $new = $lines.Clone()
            $new[$at] = "SeServiceLogonRight = " + (@($holders + "*$sid") -join ',')
        } elseif ($lines -match '^\s*\[Privilege Rights\]\s*$') {
            # No existing row: inject one under [Privilege Rights].
            $new = $lines -replace '^(\s*\[Privilege Rights\]\s*)$', "`$1`r`nSeServiceLogonRight = *$sid"
        } else {
            # No section either. Without one the re-import would change nothing and still be
            # reported as a grant.
            $new = @($lines) + @("[Privilege Rights]", "SeServiceLogonRight = *$sid")
        }
        Set-Content -LiteralPath $inf -Value $new -Encoding Unicode
        $global:LASTEXITCODE = $null
        & secedit /configure /db $sdb /cfg $inf /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning ("secedit configure $(& $outcome); grant 'Log on as a service' to " +
                "'$Account' manually.")
            return
        }
        Write-Host "  Right  : granted SeServiceLogonRight (Log on as a service) to '$Account'." -ForegroundColor Green
    } catch {
        # Best-effort, as the header says: a secedit that cannot launch, or a policy file that
        # cannot be read or written, throws under the script's Stop preference.
        Write-Warning ("'Log on as a service' was NOT granted to '$Account' ($($_.Exception.Message)); " +
            "grant SeServiceLogonRight manually (secpol.msc -> Local Policies -> User Rights " +
            "Assignment) or the service will fail to start with error 1069.")
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# --- the service token (vault BACKLOG #2702) ---------------------------------------------------------
# A service keeps every privilege its account holds unless its registration carries a
# RequiredPrivileges list; with one, the Service Control Manager strips the rest when it starts the
# service. The default virtual account holds SeImpersonatePrivilege among others, and the engine uses
# none of them. SeChangeNotifyPrivilege is the one it needs: without it Windows checks every folder
# above a file on every open.
#
# ONE LIST FOR EVERY RUN-AS ACCOUNT, so a rerun that changes the account never leaves a list this
# script did not choose. Measured 2026-10-01 on Windows 11 26200 with a stand-in token built by
# CreateRestrictedToken (write-restricted, every privilege but this one removed): the engine started,
# minted its certificate, took a message over MLLP and delivered it to a file. That is a stand-in.
# The windows-service-smoke leg reads the token of the real service.
$ServicePrivileges = @("SeChangeNotifyPrivilege")

function Get-ServiceSidTypeChoice {
    <#
      The SID type this install sets: "restricted", or "none" with the reason it is not restricted.
      Returns @{ SidType; Reason }. Reason is "" for "restricted".

      RESTRICTED ONLY FOR THE SERVICE'S OWN VIRTUAL ACCOUNT. A restricted service SID makes the token
      write-restricted: for a write, a grant to the account or to most of its groups stops counting,
      and a grant to the service SID still does (docs/SERVICE.md "Restrict the service token" holds
      the rule, stated once). NT SERVICE\<ServiceName> IS the service SID, so every grant this
      script writes for that account, and the account's own profile, still counts.

      Any other account is a different SID. Its profile and the grants written for it would stop
      counting, and no run has shown what such a service then fails to write. So LocalSystem, a gMSA
      and any other -ServiceAccount get "none", which is what Windows gives a service by default, and
      the caller says so. It is written on every run, so a rerun that changes the account cannot
      leave "restricted" behind on an account whose grants do not match it.
    #>
    param([Parameter(Mandatory)][string]$ServiceName, [string]$ServiceAccount, [switch]$Skip)
    if ($ServiceAccount -ine "NT SERVICE\$ServiceName") {
        return @{ SidType = "none"; Reason = "account" }
    }
    if ($Skip) { return @{ SidType = "none"; Reason = "switch" } }
    return @{ SidType = "restricted"; Reason = "" }
}

function Get-ServiceTokenProblem {
    <#
      Why the registration of $ServiceName does not carry SID type $SidType and exactly the
      privilege list $Privileges, or "" when it does.

      Read from the service's own registry key, where the Service Control Manager records both when
      it accepts them. -LiteralPath, so the service name is never parsed as a wildcard. A SID type
      of "none" is stored as 0 or not stored at all, and both read as "none" here.
    #>
    param(
        [Parameter(Mandatory)][string]$ServiceName,
        [Parameter(Mandatory)][ValidateSet("none", "restricted")][string]$SidType,
        [Parameter(Mandatory)][string[]]$Privileges
    )
    $props = $null
    try {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
    } catch {
        return "the registration of '$ServiceName' could not be read ($($_.Exception.Message))"
    }
    $found = @()
    $want = 0
    if ($SidType -eq "restricted") { $want = 3 }
    $have = 0
    if ($null -ne $props.PSObject.Properties['ServiceSidType']) { $have = [int]$props.ServiceSidType }
    if ($have -ne $want) { $found += "its SID type reads $have, not $want ($SidType)" }
    $held = @()
    if ($null -ne $props.PSObject.Properties['RequiredPrivileges']) {
        $held = @($props.RequiredPrivileges | Where-Object { $_ })
    }
    $extra = @($held | Where-Object { $Privileges -notcontains $_ })
    $missing = @($Privileges | Where-Object { $held -notcontains $_ })
    if ($extra.Count -gt 0 -or $missing.Count -gt 0) {
        $shown = "nothing"
        if ($held.Count -gt 0) { $shown = $held -join ", " }
        $found += "its privilege list reads $shown, not $($Privileges -join ', ')"
    }
    if ($found.Count -eq 0) { return "" }
    return "'$ServiceName' was not registered as asked: $($found -join '; ')"
}

function Set-ServiceTokenHardening {
    <#
      Set the service SID type and the RequiredPrivileges list, and read both back. Throws when it
      cannot.

      THROUGH sc.exe, which calls ChangeServiceConfig2, so the Service Control Manager itself takes
      both, for the reason Set-ServiceImage gives for not editing the registry. Win32_Service.Change,
      which sets the image path and the account above, has no argument for either one. No argument
      here holds a quote, so the Windows PowerShell 5.1 quoting problem that keeps the image path
      off sc.exe does not arise.

      WHEN THEY TAKE EFFECT IS READ, NOT ASSUMED HERE. A service gets both when Windows starts it.
      Microsoft documents a SID type change as needing a system start. A NEW service has been
      measured to hold both at its first start; a change to a service that was already installed
      has not. docs/SERVICE.md "Restrict the service token" holds that measurement, stated once.

      $LASTEXITCODE IS CLEARED BEFORE EACH CALL, and a missing one is a failure, as in Invoke-Nssm:
      a launch that fails never writes it, and the check would read what an earlier command left.

      A FAILURE DISABLES THE SERVICE before the throw, as Set-ServiceAccount does. The registration
      would otherwise start at the next boot with a token this script did not set.
    #>
    param(
        [Parameter(Mandatory)][string]$ServiceName,
        [Parameter(Mandatory)][ValidateSet("none", "restricted")][string]$SidType,
        [Parameter(Mandatory)][string[]]$Privileges
    )
    $fail = {
        param([string]$Why)
        throw "$Why $(Disable-RefusedService -ServiceName $ServiceName -Consequence 'it cannot start with a token this script did not set')"
    }
    $calls = @(
        @("sidtype", $ServiceName, $SidType),
        @("privs", $ServiceName, ($Privileges -join "/"))
    )
    foreach ($call in $calls) {
        $global:LASTEXITCODE = $null
        $said = (& sc.exe @call | Out-String).Trim()
        $exit = $LASTEXITCODE
        if ($null -eq $exit) {
            & $fail "sc.exe $($call -join ' ') did not run (it left no exit code)."
        }
        if ($exit -ne 0) { & $fail "sc.exe $($call -join ' ') failed (exit $exit): $said" }
    }
    $problem = Get-ServiceTokenProblem -ServiceName $ServiceName -SidType $SidType -Privileges $Privileges
    if ($problem) { & $fail "$problem, although sc.exe reported success." }
}

function Get-WriteGrantProblem {
    <#
      Why $Principal has no entry of its own granting Modify on the folder $Path, or "" when it has.

      Set-SecureDataDirAcl leaves a named account one way to write the data directory, its own
      grant, and a restricted service SID stops the account's groups counting on any directory
      (docs/SERVICE.md "Restrict the service token" has the rule). So "the service can write its
      data directory" is read from the DACL here and not assumed from the icacls call that was meant
      to write it: that call is best-effort and only warns when it fails.

      TWO THINGS ARE WANTED, AND ONE ENTRY NEED NOT CARRY BOTH. The grant must apply to the folder
      itself, and the files and folders created there must inherit it, or the service could create
      its store and be refused on it at the next start. Windows stores a grant written with generic
      rights as a pair, a folder-only entry and an inherit-only one, so each half is looked for on
      its own. The generic-all bit counts: an entry written that way shows no named right. A Deny
      entry is NOT read, so this can report a grant that a Deny then takes away.

      A ".\name" account is looked up under this computer's name, which is how its entry is stored.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Principal)
    $sid = $Principal
    try {
        $sid = ([Security.Principal.NTAccount]($Principal -replace '^\.\\', "$env:COMPUTERNAME\")).Translate(
            [Security.Principal.SecurityIdentifier]).Value
    } catch { }
    $acl = $null
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch {
        return "the permissions of '$Path' could not be read ($($_.Exception.Message))"
    }
    if ($null -eq $acl) {
        return "the permissions of '$Path' could not be read (Get-Acl returned nothing)"
    }
    $modify = [int][Security.AccessControl.FileSystemRights]::Modify
    $genericAll = 0x10000000
    $inheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly
    $toChildren = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $onFolder = $false
    $onChildren = $false
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        $name = "$($rule.IdentityReference)"
        $ruleSid = $name
        try {
            $ruleSid = $rule.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]).Value
        } catch { }
        if (($ruleSid -ne $sid) -and ($name -ne $Principal)) { continue }
        $rights = [int]$rule.FileSystemRights
        if ((($rights -band $modify) -ne $modify) -and (($rights -band $genericAll) -eq 0)) { continue }
        if (($rule.PropagationFlags -band $inheritOnly) -eq 0) { $onFolder = $true }
        if (($rule.InheritanceFlags -band $toChildren) -eq $toChildren) { $onChildren = $true }
    }
    if ($onFolder -and $onChildren) { return "" }
    return ("no permission on '$Path' grants '$Principal' Modify by name, for the folder and for " +
        "what is created in it")
}

# --- preflight ---------------------------------------------------------------

# Active environment is REQUIRED (ADR 0017): `serve` won't start without it, so refuse early with a
# clear message rather than registering a service that immediately exits. The name becomes a filename
# segment (environments/<name>.toml) and a CLI argument, so keep it a simple token.
if (-not $Environment) {
    throw ("specify the active environment with -Environment <name> (e.g. -Environment prod). It " +
        "selects environments/<name>.toml and the instance's PHI posture (ADR 0017).")
}
# `\z`, not `$`, which also matches before a trailing line feed, and case-sensitive, because a
# case-insensitive [A-Za-z] also matches the Kelvin sign. The text is messagefoundry/service.py's
# _SAFE_ENV_NAME, pinned by tests/test_service_control.py (BACKLOG #1680).
if ($Environment -cnotmatch '^[A-Za-z0-9._-]+\z') {
    throw ("invalid -Environment '$Environment': use letters, digits, '.', '_' or '-' (it selects " +
        "environments/<name>.toml).")
}

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Installing a Windows service requires an elevated (Administrator) PowerShell."
}

# Repo root is two levels up from this script (scripts\service\). -LockConfigDir must never lock it.
# The service does not run from it: its working directory is the install root (vault BACKLOG #2626).
# .ProviderPath, not .Path: under a PSDrive or a provider-qualified location .Path keeps that
# spelling, which no file-system path compared with it would match.
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).ProviderPath

# The default install root (vault BACKLOG #2626). Under Program Files, so a new folder there inherits
# an access list only administrators can write; the installer checks that below rather than assume
# it. With -EngineWheel the installer builds the root first (Build-EngineInstall), from the
# hash-locked dependencies and the pinned engine wheel, never editable. A passed -AppExe or
# -PythonExe gets the same check (Get-EngineInstallProblem), so a service can no longer run from a
# checkout its developers can write.
$DefaultInstallRoot = Join-Path $env:ProgramFiles "MessageFoundry\engine"
$UsesDefaultInstall = -not ($AppExe -or $PythonExe)

function Get-DefaultServiceConfig {
    <#
      The settings file a service registered without -ServiceConfig is given: messagefoundry.toml
      under $Anchor when it exists, else "". $Anchor is -ProjectRoot, or the working directory when
      there is none, which happens only when -Config is a drive root. It sits beside the value
      folder, above -Config, the layout docs/INSTALL-GUIDE.md shows. `serve` would not find that
      file on its own, so the installer names it by absolute path (vault BACKLOG #2626).
    #>
    param([Parameter(Mandatory)][string]$Anchor)
    $candidate = Join-Path $Anchor "messagefoundry.toml"
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    return ""
}

function Get-EngineInstallRoot {
    <#
      The root of the install $PythonExe belongs to: the folder above Scripts for a virtual
      environment, else the interpreter's own folder, as for a system-wide install. It is the
      service's working directory, and Get-EngineInstallProblem checks it (vault BACKLOG #2626).
    #>
    param([Parameter(Mandatory)][string]$PythonExe)
    $folder = Split-Path -Parent $PythonExe
    if ((Split-Path -Leaf $folder) -eq 'Scripts') { return (Split-Path -Parent $folder) }
    return $folder
}

function Get-EngineInstallProblem {
    <#
      Why the service must not run the engine installed at $InstallRoot, or "" when it may (vault
      BACKLOG #2626). Two refusals:

        - The engine package is not a folder in the install's site-packages, or an editable-install
          hook for it is there. An editable install imports the engine from a checkout, which its
          developers can write, so the service would run their next edit.
        - Someone other than administrators could replace the interpreter the service runs, the
          launcher, the package's __init__.py or __pycache__ folder or a venv's pyvenv.cfg,
          through the file or any folder above it. Get-NssmHomeProblem reads that, the same reading that guards nssm.exe.
          It refuses every principal outside SYSTEM, Administrators and three others, so it refuses
          Everyone, Authenticated Users and BUILTIN\Users, and the user who owns a checkout.

      NOT READ: the base interpreter a venv's python.exe starts, the standard library beside it,
      and the package's other files one by one. `serve` reports the interpreter and package it
      finds at every start.
    #>
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$PythonExe,
        [string]$AppExe
    )
    $sitePackages = Join-Path $InstallRoot "Lib\site-packages"
    $package = Join-Path $sitePackages "messagefoundry\__init__.py"
    if (-not (Test-Path -LiteralPath $package -PathType Leaf)) {
        return ("the engine package is not in its site-packages: '$package' is missing. An " +
            "editable install, a `pip install --user` copy and a package installed elsewhere all " +
            "leave it out")
    }
    # The markers messagefoundry/integrity.py's _declares_editable reads, which `serve` reports: an
    # __editable__ hook, direct_url.json declaring dir_info.editable, or a RECORD row naming an
    # editable finder or a .pth. Read here as files, because this prompt runs none of the install's
    # code.
    # The engine's own hooks only: __editable__.messagefoundry-<ver>.pth and
    # __editable___messagefoundry_<ver>_finder.py. A sibling such as messagefoundry_webconsole is
    # another distribution, and naming it as the engine would send the operator to the wrong wheel.
    # Each read refuses when it fails: an unread marker cannot be shown absent.
    try {
        $editable = @(Get-ChildItem -LiteralPath $sitePackages -Filter '__editable__*' -Force -ErrorAction Stop |
            Where-Object { $_.Name -match '^__editable__(\.messagefoundry-|_+messagefoundry_[0-9])' } |
            ForEach-Object { $_.Name })
        $distInfos = @(Get-ChildItem -LiteralPath $sitePackages -Filter 'messagefoundry-*.dist-info' -Directory -Force -ErrorAction Stop)
    } catch {
        return "its '$sitePackages' could not be listed ($($_.Exception.Message))"
    }
    foreach ($distInfo in $distInfos) {
        $directUrl = Join-Path $distInfo.FullName "direct_url.json"
        if (Test-Path -LiteralPath $directUrl -PathType Leaf) {
            try {
                $info = Get-Content -LiteralPath $directUrl -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                if ($info.dir_info -and $info.dir_info.editable) { $editable += "$($distInfo.Name)\direct_url.json" }
            } catch {
                return "its '$directUrl' could not be read ($($_.Exception.Message))"
            }
        }
        $record = Join-Path $distInfo.FullName "RECORD"
        if (Test-Path -LiteralPath $record -PathType Leaf) {
            try { $lines = @(Get-Content -LiteralPath $record -ErrorAction Stop) } catch {
                return "its '$record' could not be read ($($_.Exception.Message))"
            }
            $rows = @($lines | ForEach-Object { (($_ -split ',')[0] -split '[\\/]')[-1] } |
                Where-Object { $_ -like '__editable__*' -or $_ -like '*.pth' -or $_ -like '*_editable_impl*' })
            if ($rows) { $editable += "$($distInfo.Name)\RECORD names $($rows -join ', ')" }
        }
    }
    if ($editable) { return "it holds an editable install of the engine: $($editable -join '; ')" }
    # The interpreter and the package are known to exist by now, so the list is never empty. The
    # package's __pycache__ is read too, as `serve`'s install_trust_paths reads it: a cache file
    # there runs in place of the source beside it.
    $cache = Join-Path (Split-Path -Parent $package) "__pycache__"
    $files = @(@($PythonExe, $package, $cache, $AppExe, (Join-Path $InstallRoot "pyvenv.cfg")) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    return (Get-NssmHomeProblem -File $files)
}

function Get-EngineBuildProblem {
    <#
      Why Build-EngineInstall must not build $InstallRoot, or "" when it may (vault BACKLOG #2626).
      Read before anything acts. It hashes the operator's wheel and lock where they lie, which
      anyone who can write that folder can change later, so Build-EngineInstall hashes the copies
      it installs from again.

      $BasePython must be a CPython 3.14 or later interpreter itself. A virtual environment's
      python.exe, a launcher such as py.exe and a package manager's shim each start another
      interpreter, which this would not read, so a python3<minor>.dll must sit beside it. It, that
      DLL and its Lib and DLLs folders are then read as the engine install is: anyone but
      administrators able to write one of them, or a folder above them, is refused. This script
      runs it elevated, and the built venv's python.exe starts it at every service start. NOT READ:
      the files inside Lib and DLLs one by one, and any folder below them.

      The root must not exist yet. A folder that already exists carries an access list this
      script did not set, and an explicit inheritable entry on it, such as CREATOR OWNER, would
      reach every file pip writes.

      A $Wheelhouse, when passed, must be a folder holding at least one wheel (vault BACKLOG
      #4597). Its wheels are not hashed here: the lock pins each one by hash at install time.
    #>
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$Wheel,
        [Parameter(Mandatory)][AllowEmptyString()][string]$WheelSha256,
        [Parameter(Mandatory)][string]$RequirementsLock,
        [Parameter(Mandatory)][AllowEmptyString()][string]$LockSha256,
        [Parameter(Mandatory)][AllowEmptyString()][string]$BasePython,
        [string]$Wheelhouse
    )
    if ($Wheelhouse) {
        if (-not (Test-Path -LiteralPath $Wheelhouse -PathType Container)) {
            return "-Wheelhouse '$Wheelhouse' is not a folder"
        }
        $houseWheels = @(Get-ChildItem -LiteralPath $Wheelhouse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.whl' })
        if (-not $houseWheels) { return "-Wheelhouse '$Wheelhouse' holds no wheel (*.whl)" }
    }
    foreach ($pin in @(@("-EngineWheelSha256", $WheelSha256), @("-RequirementsLockSha256", $LockSha256))) {
        if ($pin[1] -notmatch '^[0-9A-Fa-f]{64}$') {
            return "$($pin[0]) must be a SHA-256 as 64 hex characters, not '$($pin[1])'"
        }
    }
    if (-not (Test-Path -LiteralPath $Wheel -PathType Leaf)) { return "the engine wheel '$Wheel' does not exist" }
    # The engine's own distribution. messagefoundry_webconsole and the toolkit are others.
    if ((Split-Path -Leaf $Wheel) -notmatch '^messagefoundry-[0-9][^-]*-.+\.whl$') {
        return "'$Wheel' is not an engine wheel, whose name starts messagefoundry-<version>-"
    }
    $problem = Get-FilePinProblem -Path $Wheel -Expected $WheelSha256
    if ($problem) { return $problem }
    if (-not (Test-Path -LiteralPath $RequirementsLock -PathType Leaf)) {
        return "the dependency lock '$RequirementsLock' does not exist. Pass -RequirementsLock"
    }
    $problem = Get-FilePinProblem -Path $RequirementsLock -Expected $LockSha256
    if ($problem) { return $problem }
    if (-not $BasePython -or -not (Test-Path -LiteralPath $BasePython -PathType Leaf)) {
        return "no Python was found to make the virtual environment from. Pass -BasePython"
    }
    $baseDir = Split-Path -Parent $BasePython
    # A drive root has no folder above it.
    $cfgs = @($baseDir, (Split-Path -Parent $baseDir)) | Where-Object { $_ } |
        ForEach-Object { Join-Path $_ "pyvenv.cfg" }
    foreach ($cfg in $cfgs) {
        if (Test-Path -LiteralPath $cfg) {
            return ("'$BasePython' is a virtual environment's interpreter. Pass -BasePython with " +
                "the python.exe of a Python installed for all users")
        }
    }
    $dlls = @(Get-ChildItem -LiteralPath $baseDir -Filter 'python3*.dll' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^python3\d+\.dll$' } |
        Sort-Object { [int]($_.Name -replace '^python3(\d+)\.dll$', '$1') })
    if (-not $dlls) {
        return ("'$BasePython' has no python3<minor>.dll beside it, so it is a launcher or a shim " +
            "rather than an interpreter. Pass -BasePython with the python.exe of a Python " +
            "installed for all users")
    }
    $dll = $dlls[-1]
    $minor = [int]($dll.Name -replace '^python3(\d+)\.dll$', '$1')
    if ($minor -lt 14) { return "'$BasePython' is Python 3.$minor, and the engine needs 3.14 or later" }
    $read = @($BasePython, $dll.FullName) + @(@("Lib", "DLLs") | ForEach-Object { Join-Path $baseDir $_ } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Container })
    $holders = Get-NssmHomeProblem -File $read
    if ($holders) {
        return ("the Python '$BasePython' is not administrator-only: $holders. Pass -BasePython " +
            "with a Python installed for all users")
    }
    if (Test-Path -LiteralPath $InstallRoot) {
        return ("'$InstallRoot' already exists, and the build makes it. Leave -EngineWheel out to " +
            "use the install there as it is, or stop the service, delete the folder and re-run")
    }
    return ""
}

function Invoke-EngineBuildStep {
    <#
      Run one native step of Build-EngineInstall, and throw naming the step when it fails. Each
      argument is escaped for this host, and $LASTEXITCODE is cleared first, as in Invoke-Nssm,
      which says why. The program's output goes to the console, not to the caller.

      KEPT APART FROM Invoke-Nssm, though the exit-code handling is the same (BACKLOG #4594):
      Invoke-Nssm runs only the checked nssm.exe and carries -Secret, and tests pin its shape.
    #>
    param(
        [Parameter(Mandatory)][string]$What,
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string[]]$Arguments
    )
    $legacy = Test-LegacyNativeArgumentPassing
    $sent = @($Arguments | ForEach-Object { ConvertTo-NativeArgument "$_" -Legacy:$legacy })
    $global:LASTEXITCODE = $null
    & $Exe @sent | Out-Host
    $exit = $LASTEXITCODE
    if ($null -eq $exit) { throw "$What failed (no exit code: '$Exe' did not run)" }
    if ($exit -ne 0) { throw "$What failed (exit $exit)" }
}

function Build-EngineInstall {
    <#
      Build the default install root with -EngineWheel (vault BACKLOG #2626): a virtual environment
      only administrators can write, holding the dependencies the pinned requirements.lock names by
      hash and the pinned engine wheel, never editable. Get-EngineBuildProblem has cleared the
      inputs, including that the root does not exist yet. In this order:

        1. Make the root and any missing folder above it administrator-only (New-AdminOnlyFolder).
           A folder above it that already existed keeps its own access list.
        2. Refuse unless Get-NssmHomeProblem reads the root and every folder above it as
           administrator-only.
        3. Copy the wheel and the lock into a folder in the root, and refuse unless each copy has
           its pinned SHA-256. pip reads the copies, which only an administrator can change.
        4. Point TEMP and TMP at a folder in the root, and clear TMPDIR, so the files pip downloads and unpacks sit
           where only administrators can write too, not in the operator's own temp folder.
        5. Make the venv, and refuse unless its pyvenv.cfg names $BasePython's folder as home.
        6. Install the lock with --require-hashes and --only-binary :all:, so no source
           distribution is built, then the wheel with --no-deps, then run pip check. pip reads no
           configuration file or PIP_ variable meanwhile: PIP_CONFIG_FILE is the null device, as
           ensurepip sets it, and the operator's PIP_ variables, TEMP and TMP are put back after.
           With $Wheelhouse, its wheels are copied into the stage in step 3, and both installs
           run with --no-index, the lock's from that copy with --find-links (vault BACKLOG #4597).
        7. Make Administrators the owner of everything in the root.

      Unless every step completes, Ctrl+C included, the root is deleted, so a re-run does not meet
      a half-built one; a delete that fails is named in a warning. Get-EngineInstallProblem then
      reads what was built.
    #>
    param(
        [Parameter(Mandatory)][string]$InstallRoot,
        [Parameter(Mandatory)][string]$Wheel,
        [Parameter(Mandatory)][string]$WheelSha256,
        [Parameter(Mandatory)][string]$RequirementsLock,
        [Parameter(Mandatory)][string]$LockSha256,
        [Parameter(Mandatory)][string]$BasePython,
        [string]$Wheelhouse
    )
    if (Test-Path -LiteralPath $InstallRoot) {
        throw "'$InstallRoot' already exists, so it is not built over. Nothing was installed."
    }
    $stage = Join-Path $InstallRoot "wheelhouse"
    $buildTemp = Join-Path $InstallRoot "buildtemp"
    $saved = @{}
    # $null removes the variable. [Environment]::SetEnvironmentVariable($name, $null) does not on
    # PowerShell 7, which passes an empty string and leaves the variable defined but empty.
    $setVariable = {
        param([string]$Name, $Value)
        if ($null -eq $Value) { Remove-Item -LiteralPath "Env:$Name" -ErrorAction SilentlyContinue }
        else { Set-Item -LiteralPath "Env:$Name" -Value $Value }
    }
    $built = $false
    # finally, not catch: Ctrl+C stops the pipeline without running a catch block.
    try {
        New-AdminOnlyFolder -Path $InstallRoot | Out-Null
        $holders = Get-NssmHomeProblem -File (Join-Path $InstallRoot "pyvenv.cfg")
        if ($holders) {
            throw ("'$InstallRoot' is not administrator-only: $holders. Nothing was installed. Fix " +
                "its permissions or a folder above it, and re-run.")
        }
        New-Item -ItemType Directory -Path $stage | Out-Null
        $stagedWheel = Join-Path $stage (Split-Path -Leaf $Wheel)
        $stagedLock = Join-Path $stage "requirements.lock"
        Copy-Item -LiteralPath $Wheel -Destination $stagedWheel
        Copy-Item -LiteralPath $RequirementsLock -Destination $stagedLock
        foreach ($copy in @(@($stagedWheel, $WheelSha256, "engine wheel"),
                @($stagedLock, $LockSha256, "dependency lock"))) {
            $problem = Get-FilePinProblem -Path $copy[0] -Expected $copy[1]
            if ($problem) { throw "Refusing the $($copy[2]): $problem. Nothing was installed." }
        }
        # The wheelhouse's wheels, copied where only administrators can write, as the lock is. Their
        # hashes are the lock's to check, at install time.
        $noIndex = @()
        $findLinks = @()
        if ($Wheelhouse) {
            $stagedDeps = Join-Path $stage "deps"
            New-Item -ItemType Directory -Path $stagedDeps | Out-Null
            Get-ChildItem -LiteralPath $Wheelhouse -File -Force | Where-Object { $_.Extension -eq '.whl' } |
                ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stagedDeps $_.Name) }
            $noIndex = @("--no-index")
            $findLinks = @("--find-links", $stagedDeps)
        }
        New-Item -ItemType Directory -Path $buildTemp | Out-Null
        # Saved together and before any is changed, so the finally below puts back exactly these.
        # TMPDIR too: Python's tempfile reads it before TEMP and TMP, so it is cleared.
        $names = @(@(Get-ChildItem Env: | Where-Object { $_.Name -like 'PIP_*' } |
                ForEach-Object { $_.Name }) + @("PIP_CONFIG_FILE", "TEMP", "TMP", "TMPDIR") |
            Select-Object -Unique)
        foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
        foreach ($name in $names) { & $setVariable $name $null }
        # os.devnull on Windows. pip then loads no configuration file at all.
        & $setVariable "PIP_CONFIG_FILE" "nul"
        & $setVariable "TEMP" $buildTemp
        & $setVariable "TMP" $buildTemp
        Invoke-EngineBuildStep -What "making the virtual environment" -Exe $BasePython `
            -Arguments @("-I", "-m", "venv", $InstallRoot)
        $cfg = Join-Path $InstallRoot "pyvenv.cfg"
        $venvHome = @(Get-Content -LiteralPath $cfg | Where-Object { $_ -match '^\s*home\s*=' } |
            ForEach-Object { ($_ -split '=', 2)[1].Trim().TrimEnd('\') })
        $baseDir = (Split-Path -Parent $BasePython).TrimEnd('\')
        if ($venvHome.Count -ne 1 -or $venvHome[0] -ne $baseDir) {
            throw "'$cfg' names home '$($venvHome -join ', ')', not '$baseDir'. Nothing was installed."
        }
        $venvPython = Join-Path $InstallRoot "Scripts\python.exe"
        $pipOptions = @("--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir")
        $pip = @("-I", "-m", "pip", "install") + $pipOptions
        Invoke-EngineBuildStep -What "installing the dependencies requirements.lock pins" `
            -Exe $venvPython -Arguments ($pip + $noIndex + $findLinks + @("--require-hashes", "--only-binary", ":all:", "-r", $stagedLock))
        Invoke-EngineBuildStep -What "installing the engine wheel" -Exe $venvPython `
            -Arguments ($pip + $noIndex + @("--no-deps", $stagedWheel))
        # --no-deps skipped the wheel's own requirements, so a lock from another release is caught
        # here rather than at the service's first start.
        Invoke-EngineBuildStep -What "checking the installed dependencies" -Exe $venvPython `
            -Arguments (@("-I", "-m", "pip", "check") + $pipOptions)
        foreach ($name in @("TEMP", "TMP", "TMPDIR")) { & $setVariable $name $saved[$name] }
        # Only administrators can write these, so one left behind is clutter, not a hole: a warning,
        # never a reason to delete the install just built.
        try { Remove-Item -LiteralPath $stage, $buildTemp -Recurse -Force -ErrorAction Stop } catch {
            Write-Warning "Could not delete the build's copies in '$InstallRoot' ($($_.Exception.Message)); delete them by hand."
        }
        Invoke-EngineBuildStep -What "making Administrators the owner of '$InstallRoot'" -Exe "icacls" `
            -Arguments @($InstallRoot, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q")
        $built = $true
    } finally {
        foreach ($name in $saved.Keys) { & $setVariable $name $saved[$name] }
        if (-not $built -and (Test-Path -LiteralPath $InstallRoot)) {
            Remove-Item -LiteralPath $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $InstallRoot) {
                Write-Warning ("The unfinished install '$InstallRoot' could not be deleted. Delete it " +
                    "before building again: -EngineWheel refuses a root that exists.")
            }
        }
    }
    Write-Host "Engine installed to $InstallRoot from $(Split-Path -Leaf $Wheel)"
}

function Format-QuotedPath {
    <#
      $Path in double quotes for the service's command line. A drive root such as D:\ ends in a
      backslash, which the command-line parser would read as escaping the closing quote. Trailing
      backslashes are doubled, and the parser reads each pair as one (vault BACKLOG #2626).
    #>
    param([Parameter(Mandatory)][string]$Path)
    # No Windows path holds a double quote. One here would end the quoted path early, and the
    # parser would read the rest as more arguments, such as a second --host.
    if ($Path.Contains('"')) { throw "A path on the service's command line cannot contain a double quote: $Path" }
    Assert-NoNssmExpansion $Path
    return '"' + ($Path -replace '\\+$', '$0$0') + '"'
}

function Test-ListenHost {
    <#
      Whether $Value can go on the service's command line as the --host value: an IP address, or a
      host name of letters, digits, hyphens and dots. It goes in unquoted, so anything else, such as
      a space, would add arguments (vault BACKLOG #2626).

      An IPv4 address must be written as four numbers. IPAddress.TryParse also takes shorthand such
      as '0' or '1.2', and the engine's resolver reads '0' as 0.0.0.0, every interface. For the
      same reason a host name's last label may not be all digits or start with 0x, so '0x0' is
      refused too.

      '%' is taken only before a numeric IPv6 zone, such as fe80::1%12. nssm expands %NAME% in the
      stored arguments at start, and PowerShell 7's IPAddress.TryParse takes a named zone, such as
      ::1%PATH%, so a named one would reach the service as more arguments.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    # ASCII only: [0-9], not \d, which matches other scripts' digits, and case-sensitive operators,
    # because a case-insensitive [A-Za-z] also matches the Kelvin sign. Nine zone digits stay inside
    # a uint32; IPAddress.TryParse silently drops a zone past it.
    if ($Value -cnotmatch '^(?=.{1,253}\z)[A-Za-z0-9.:-]+(%[0-9]{1,9})?\z') { return $false }
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Value, [ref]$parsed)) {
        if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $true }
        # No leading zero: the resolver reads '010' as octal.
        return $Value -cmatch '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}\z'
    }
    $label = '[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    return $Value -cmatch "^($label\.)*(?![0-9]+\z)(?!0[xX])$label\z"
}

function Get-LockPathProblem {
    <#
      Why -LockConfigDir must not lock $Path, or "" when it may. Locking strips inherited access,
      grants SYSTEM and Administrators full control and the service account read, and makes
      Administrators the owner of everything below $Path (Set-SecureConfigAcl). So $Path must not be
      a volume root, a junction or mounted folder, or a folder that holds or is any of $Holds, such
      as the data directory or this checkout. With -NotWithin, it must also not be inside one of
      those folders. With -OnlyFolders, every folder directly in $Path must be one of those: a
      folder that also holds, say, a File connection's drop folders is not MessageFoundry's own,
      and locking it would take the service's write access to them (vault BACKLOG #2626).

      The holds and not-within rules compare through Get-PathContainment (BACKLOG #4594), so an
      8.3 short name, a \\?\ prefix or a trailing dot is read as the folder it names, and a path it
      cannot read in one spelling is refused as unread. ConvertTo-ComparablePath names the
      spellings it still keeps apart, at least a substituted or mapped drive.

      With -AllowMissing, a $Path that does not exist yet is judged on the path checks alone: it is
      no junction and holds no folder, since the caller creates it (the secrets directory).
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Holds = @(),
        [string[]]$NotWithin = @(),
        [AllowNull()][string[]]$OnlyFolders = $null,
        [switch]$AllowMissing
    )
    $comparable = ConvertTo-ComparablePath $Path
    if (-not $comparable) { return "it could not be read in one spelling, so it cannot be shown not to be a volume root" }
    $root = [System.IO.Path]::GetPathRoot($comparable)
    if ($root -and $comparable.TrimEnd('\') -eq $root.TrimEnd('\')) { return "it is the root of a volume" }
    # Unread, it cannot be shown not to be a junction, so it is not locked. Only Get-Item's
    # not-found error counts as absent: Test-Path also answers $false for a path it cannot read.
    $item = $null
    $absent = $false
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { $absent = $true }
    catch { $absent = $false }
    if (-not $item) {
        if (-not ($AllowMissing -and $absent)) {
            return "it does not exist or could not be read"
        }
        $OnlyFolders = $null
    } elseif ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        return "it is a junction, a link or a mounted volume"
    }
    foreach ($kept in @($Holds | Where-Object { $_ })) {
        switch (Get-PathContainment -Path $kept -Root $Path) {
            "inside" { return "it holds '$kept'" }
            "unread" { return "it may hold '$kept', which could not be compared with it" }
        }
    }
    foreach ($outer in @($NotWithin | Where-Object { $_ })) {
        switch (Get-PathContainment -Path $Path -Root $outer) {
            "inside" { return "it is inside '$outer'" }
            "unread" { return "it may be inside '$outer', which could not be compared with it" }
        }
    }
    if ($null -ne $OnlyFolders) {
        $own = @($OnlyFolders | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
        try {
            $others = @(Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction Stop |
                Where-Object { $own -notcontains $_.FullName.TrimEnd('\') } | ForEach-Object { $_.Name })
        } catch {
            return "its folders could not be listed ($($_.Exception.Message))"
        }
        if ($others) { return "it holds other folders: $($others -join ', ')" }
    }
    return ""
}

# --- absolute paths, before anything consumes one (BACKLOG #1554) -----------------------------------
# A service resolves a relative path against its own working directory, so every path baked into the
# registration must be absolute. Only -Config was normalized, and it was normalized LATE - after
# Resolve-Nssm had already joined a possibly-relative -DataDir, and after Test-Path had validated a
# relative -DbPath against a DIFFERENT directory from the one the service would resolve it against.
# That is the whole defect: one path, validated here against the operator's shell location, resolved
# there against AppDirectory, then the checkout and now the install root.
#
# NOT Resolve-Path: it THROWS on a path that does not exist, and a first install legitimately has no
# database file yet. GetUnresolvedProviderPathFromPSPath normalizes without requiring existence.
#
# THE ANCHOR IS $PWD, THE DIRECTORY THE OPERATOR RAN THIS FROM - not $PSScriptRoot and not $RepoRoot.
# A relative path an operator types means "from where I am standing"; anchoring it to the script's own
# location would silently relocate it, which is a quieter version of the same bug.
function Resolve-AbsolutePath {
    param([Parameter(Mandatory)][string]$Path)
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function ConvertTo-NormalPath {
    <#
      $Path, absolute, with '..' and '.' segments and forward slashes resolved and no trailing
      backslash (a volume root keeps its own), or $null when .NET cannot read it as a path. Used
      for the secrets directory, whose checks compare paths as written. It does not make every
      spelling of a folder one spelling: at least an 8.3 short name, a \\?\ path, a UNC path to
      this machine and a substituted or mapped drive keep their own.
    #>
    param([Parameter(Mandatory)][string]$Path)
    try { $full = [System.IO.Path]::GetFullPath($Path) }
    catch [System.ArgumentException], [System.NotSupportedException], [System.IO.PathTooLongException] {
        return $null
    }
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd('\') -eq $root.TrimEnd('\')) { return $root }
    return $full.TrimEnd('\')
}

function Get-LongPathName {
    <#
      The long form Windows gives the existing path $Path (GetLongPathNameW), so each 8.3 short name
      in it reads as the name it stands for, or $null when it cannot be read. .NET and PowerShell 7
      leave a short name as written, and PowerShell 7's -Filter does not match one.
    #>
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (-not ('MessageFoundryInstall.LongPathName' -as [type])) {
            Add-Type -Namespace MessageFoundryInstall -Name LongPathName -MemberDefinition (
                '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] ' +
                'public static extern uint GetLongPathNameW(string shortPath, System.Text.StringBuilder longPath, uint size);')
        }
        $buffer = New-Object System.Text.StringBuilder 32768
        $length = [MessageFoundryInstall.LongPathName]::GetLongPathNameW($Path, $buffer, 32768)
    } catch {
        return $null
    }
    if ($length -eq 0 -or $length -ge 32768) { return $null }
    return $buffer.ToString()
}

function ConvertTo-ComparablePath {
    <#
      $Path in one spelling for an at-or-inside test, or $null when it cannot be read as one
      (BACKLOG #4594). ConvertTo-NormalPath's form, which already drops a trailing dot or space
      from a name as Windows does, and then:

        - A \\?\ or \\.\ prefix on a drive or UNC path is taken off. Under \\?\ a name is taken as
          written, so a name there that ends in a dot or a space, or is '.' or '..', is not the
          name Windows makes of it elsewhere. Such a path is unread, never trimmed. Any other
          device path, such as \\.\pipe\x, is unread.
        - A path holding '~' has the part of it that exists read in its long form
          (Get-LongPathName), so an 8.3 short name reads as the folder it names. A part that does
          not exist yet is kept as written; a part whose existence cannot be read makes the path
          unread.

      NOT MADE ONE SPELLING: at least a substituted or mapped drive, a UNC path to this machine, and
      a junction or link that reaches the same folder each keep their own.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    if (-not $Path) { return $null }
    $spelled = $Path -replace '/', '\'
    if ($spelled -match '^\\\\[?.]\\') {
        $literal = $spelled[2] -eq '?'
        $rest = $spelled.Substring(4)
        if ($rest -match '^UNC\\(.+)$') { $rest = '\\' + $Matches[1] }
        elseif ($rest -match '^[A-Za-z]:$') { $rest += '\' }
        elseif ($rest -notmatch '^[A-Za-z]:\\') { return $null }
        if ($literal) {
            $names = @($rest.Split('\') | Select-Object -Skip 1 | Where-Object { $_ })
            if (@($names | Where-Object { $_ -eq '.' -or $_ -eq '..' -or $_ -match '[. ]$' }).Count) { return $null }
        }
        $spelled = $rest
    }
    $full = ConvertTo-NormalPath $spelled
    # PowerShell 7's GetFullPath already expands a short name; Windows PowerShell 5.1's does not
    # when the path ends in a part that does not exist yet (measured), so the existing part is read.
    if (-not $full -or -not $full.Contains('~')) { return $full }
    $head = $full
    $tail = @()
    while ($head) {
        $exists = $false
        try { $null = Get-Item -LiteralPath $head -Force -ErrorAction Stop; $exists = $true }
        catch [System.Management.Automation.ItemNotFoundException] { $exists = $false }
        catch { return $null }
        if ($exists) { break }
        # A part that does not exist is no short name for anything, so it is kept as written.
        $tail = @([System.IO.Path]::GetFileName($head)) + $tail
        $head = [System.IO.Path]::GetDirectoryName($head)
    }
    if (-not $head) { return $null }
    $long = Get-LongPathName $head
    if (-not $long) { return $null }
    if (-not $tail) { return ConvertTo-NormalPath $long }
    return ConvertTo-NormalPath ((@($long.TrimEnd('\')) + $tail) -join '\')
}

function Get-PathContainment {
    <#
      "inside" when $Path is $Root or a folder or file below it, "outside" when it is not, and
      "unread" when either cannot be read in one spelling (ConvertTo-ComparablePath). The one
      at-or-inside test every caller here makes (BACKLOG #4594); each caller decides what an
      unread path means for it, and none may take it as outside where that would pass a check.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Root)
    $p = ConvertTo-ComparablePath $Path
    $r = ConvertTo-ComparablePath $Root
    if (-not $p -or -not $r) { return "unread" }
    if (($p.TrimEnd('\') + '\').StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        return "inside"
    }
    return "outside"
}

$DataDir = Resolve-AbsolutePath $DataDir
# -EngineWheel builds the default root further down (vault BACKLOG #2626). Its inputs are read here,
# before anything acts, and its companions are refused without it rather than silently ignored.
$BuildsInstall = [bool]$EngineWheel
if ($BuildsInstall) {
    if (-not $UsesDefaultInstall) {
        throw ("-EngineWheel builds the default install root '$DefaultInstallRoot', so it cannot be " +
            "combined with -AppExe or -PythonExe.")
    }
    $EngineWheel = Resolve-AbsolutePath $EngineWheel
    if ($RequirementsLock) { $RequirementsLock = Resolve-AbsolutePath $RequirementsLock }
    else { $RequirementsLock = Join-Path (Split-Path -Parent $EngineWheel) "requirements.lock" }
    if ($BasePython) { $BasePython = Resolve-AbsolutePath $BasePython }
    else {
        $onPath = Get-Command python -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        $BasePython = if ($onPath) { $onPath.Source } else { "" }
    }
    if ($Wheelhouse) { $Wheelhouse = Resolve-AbsolutePath $Wheelhouse }
    $buildProblem = Get-EngineBuildProblem -InstallRoot $DefaultInstallRoot -Wheel $EngineWheel `
        -WheelSha256 $EngineWheelSha256 -RequirementsLock $RequirementsLock `
        -LockSha256 $RequirementsLockSha256 -BasePython $BasePython -Wheelhouse $Wheelhouse
    if ($buildProblem) { throw "Not building the engine install '$DefaultInstallRoot': $buildProblem." }
} elseif ($EngineWheelSha256 -or $RequirementsLock -or $RequirementsLockSha256 -or $BasePython) {
    throw ("-EngineWheelSha256, -RequirementsLock, -RequirementsLockSha256 and -BasePython go only " +
        "with -EngineWheel.")
}
if ($Wheelhouse -and -not $BuildsInstall) { throw "-Wheelhouse goes only with -EngineWheel." }
# With -PythonExe alone there is no launcher to name, and nothing below reads one.
if ($UsesDefaultInstall) { $AppExe = Join-Path $DefaultInstallRoot "Scripts\messagefoundry.exe" }
elseif ($AppExe) { $AppExe = Resolve-AbsolutePath $AppExe }
# The interpreter the service runs (vault BACKLOG #2701). Named here, with the other paths, so it
# is absolute before anything consumes it. Empty when none is found; refused below.
if ($PythonExe) { $PythonExe = Resolve-AbsolutePath $PythonExe }
elseif ($BuildsInstall) { $PythonExe = Join-Path $DefaultInstallRoot "Scripts\python.exe" }
else { $PythonExe = Get-EngineInterpreter -AppExe $AppExe }
# A root still to be built has neither file yet; both are checked once it is built, below.
if (-not $BuildsInstall) {
    # The launcher only names the install, so it is required only while it is what finds the
    # interpreter. With -PythonExe the service's program is already named.
    if (-not $PSBoundParameters.ContainsKey('PythonExe') -and -not (Test-Path -LiteralPath $AppExe)) {
        throw ("Engine executable not found at: $AppExe`nBuild the install root with -EngineWheel " +
            "(docs/SERVICE.md 'Install the engine where only administrators can write'), or pass " +
            "-AppExe, or name the interpreter with -PythonExe.")
    }
    # NOT CHECKED: that this interpreter can import the engine. Finding out would mean running the
    # install's code from this elevated prompt. A wrong -PythonExe shows as ModuleNotFoundError in
    # the service's error log at its first start.
    if (-not $PythonExe -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
        throw ("The Python interpreter the service runs was not found" +
            $(if ($PythonExe) { " at: $PythonExe" } else { " beside '$AppExe' or one folder up" }) +
            ".`nThe service runs the interpreter directly, in isolated mode, and not the " +
            "messagefoundry.exe launcher. Pass -PythonExe with the python.exe of the install the " +
            "engine is in (docs/SERVICE.md 'The service launch').")
    }
}
# No default (vault BACKLOG #2626). It used to be the checkout's samples\config: a demo graph, in a
# folder its developers can write, run as the service account.
if (-not $Config) {
    throw ("Pass -Config with the config directory the service loads. It has no default: the old " +
        "one was this checkout's samples\config, a demo graph (docs/SERVICE.md 'Install').")
}
$Config = Resolve-AbsolutePath $Config
# The working directory is the install root, never the checkout (vault BACKLOG #2626). -m resolves
# nothing against it: the service runs isolated (-I).
$AppDirectory = Get-EngineInstallRoot -PythonExe $PythonExe
if ($ProjectRoot) { $ProjectRoot = Resolve-AbsolutePath $ProjectRoot }
else { $ProjectRoot = Split-Path -Parent $Config }
# What `serve` resolves the value file and its default settings file under: -ProjectRoot, else
# its working directory.
$ValuesAnchor = if ($ProjectRoot) { $ProjectRoot } else { $AppDirectory }
if ($ServiceConfig) { $ServiceConfig = Resolve-AbsolutePath $ServiceConfig }
else { $ServiceConfig = Get-DefaultServiceConfig -Anchor $ValuesAnchor }
if (-not $ServiceConfig) {
    throw ("no settings file to register: pass -ServiceConfig <path>, or put messagefoundry.toml " +
        "in '$ValuesAnchor'. 'serve' refuses to start as the service with no --service-config " +
        "(vault BACKLOG #2626).")
}
# Derived from the ALREADY-absolute $DataDir, so the default is absolute without a second pass.
if (-not $DbPath) { $DbPath = Join-Path $DataDir "messagefoundry.db" }
else { $DbPath = Resolve-AbsolutePath $DbPath }
# The secrets directory (vault BACKLOG #2595 slice C, ADR 0214). A rerun without -SecretsDir keeps
# the one an earlier install named, so files already moved there are not left behind. The default
# sits beside the data directory, not in it: its files are plain, and ADR 0214 keeps them out of
# what a data-directory backup copies.
$RegisteredSecretsDir = Get-RegisteredEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_SECRETS_DIRECTORY"
# Trimmed because the engine strips it, so a value the engine reads as absolute is not refused as relative.
if ($RegisteredSecretsDir) { $RegisteredSecretsDir = ConvertTo-EngineStripped $RegisteredSecretsDir }
# Every secrets-directory path is compared in one spelling, '..' segments and forward slashes
# resolved: Get-LockPathProblem's rules and the named and sharer checks compare paths as written.
if ($RegisteredSecretsDir -and ($RegisteredSecretsDir -match '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])')) {
    $normal = ConvertTo-NormalPath $RegisteredSecretsDir
    if (-not $normal) {
        throw ("The service's MEFOR_SECRETS_DIRECTORY, '$RegisteredSecretsDir', is not a usable path. " +
            "Pass -SecretsDir with the directory to use.")
    }
    $RegisteredSecretsDir = $normal
}
if ($SecretsDir) {
    $normal = ConvertTo-NormalPath (Resolve-AbsolutePath $SecretsDir)
    if (-not $normal) { throw "-SecretsDir '$SecretsDir' is not a usable path." }
    $SecretsDir = $normal
}
elseif ($RegisteredSecretsDir) {
    # A drive path or a UNC path; Path.IsPathFullyQualified is not in Windows PowerShell 5.1.
    if ($RegisteredSecretsDir -notmatch '^([A-Za-z]:\\|\\\\[^\\])') {
        throw ("The service's MEFOR_SECRETS_DIRECTORY, '$RegisteredSecretsDir', is not an absolute " +
            "path, and the engine refuses it. Pass -SecretsDir with the directory to use.")
    }
    $SecretsDir = $RegisteredSecretsDir
} else {
    # A volume root has no folder to sit beside: 'D:\' would give the drive-relative 'D:-secrets'.
    $DataParent = Split-Path -Parent $DataDir
    if (-not $DataParent) {
        throw "-DataDir '$DataDir' is a volume root, so the secrets directory has no default. Pass -SecretsDir."
    }
    $SecretsDir = Join-Path $DataParent "$(Split-Path -Leaf $DataDir)-secrets"
}

$NssmDir = Resolve-AbsolutePath $NssmDir
# NSSM is resolved before a build (vault BACKLOG #2626), so an -NssmDir at or inside the root would
# make the root first, and the build refuses a root that exists.
# Compared through Get-PathContainment (BACKLOG #4594), so a short name, a \\?\ prefix or a
# trailing dot is caught; a path it cannot read in one spelling is refused, never taken as outside.
if ($BuildsInstall -and ((Get-PathContainment -Path $NssmDir -Root $DefaultInstallRoot) -ne 'outside')) {
    throw ("-NssmDir '$NssmDir' is inside the install root '$DefaultInstallRoot' that -EngineWheel builds, " +
        "or could not be compared with it. Keep it outside, spelled as a plain drive path.")
}

# --- the environment an existing service would keep (BACKLOG #6310) ------------------------------------
# A rerun rewrites the service's program and arguments, and none of its environment lists, so an
# override or a secret set there earlier would still reach the engine after a reinstall reported as
# clean. Read before anything acts; only the names are printed.
$EnvironmentResidue = @(Get-ServiceEnvironmentResidue -ServiceKey "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName")
# -KeepServiceEnvironment keeps the variables named here; a list or key that could not be read, or
# an entry that names no variable, is not a variable anyone chose to keep, so it refuses with or
# without the switch. Told apart by form: every variable is written "'NAME' in <list>".
$EnvironmentUnread = @($EnvironmentResidue | Where-Object { $_ -notlike "'*" })
if ($EnvironmentUnread) {
    throw ("'$ServiceName' is already registered, and this installer could not read all of its " +
        "environment: " + ($EnvironmentUnread -join ', ') + ". What it holds would still reach the " +
        "engine, so the reinstall is refused with or without -KeepServiceEnvironment. Let Administrators " +
        "read the service's registry key, or replace the value with a list of NAME=value text with " +
        "no unnamed entry, and re-run. Nothing was changed.")
}
if ($EnvironmentResidue -and -not $KeepServiceEnvironment) {
    throw ("'$ServiceName' is already registered with environment variables this reinstall would keep: " +
        ($EnvironmentResidue -join ', ') + ". A rerun rewrites the service's program and arguments, not " +
        "these, so each would still reach the engine. Remove the ones you no longer want in the registry, " +
        "printing no value, as docs/SERVICE.md 'Start / stop / status' shows, or re-run with " +
        "-KeepServiceEnvironment to keep them all. Nothing was changed.")
}
if ($EnvironmentResidue) {
    # Reached only with -KeepServiceEnvironment: the refusal above throws without it.
    Write-Warning ("-KeepServiceEnvironment: '$ServiceName' keeps " + ($EnvironmentResidue -join ', ') +
        ". Each still reaches the engine at its next start.")
}

# --- the service's command line, built before anything acts (vault BACKLOG #2626) --------------------
# Built here, so a value it refuses stops the install before the NSSM copy below. -ListenHost goes
# in unquoted, so it is checked; Format-QuotedPath refuses a path holding a double quote or '%'
# (Assert-NoNssmExpansion says why).
if (-not (Test-ListenHost $ListenHost)) {
    throw ("invalid -ListenHost '$ListenHost': pass an IP address, such as 127.0.0.1, or a host " +
        "name of letters, digits, hyphens and dots.")
}
$AppParams = "$EngineInterpreterOptions -m messagefoundry serve --config $(Format-QuotedPath $Config) --db $(Format-QuotedPath $DbPath) --host $ListenHost --port $Port --log-level $LogLevel --env $Environment"
# Absolute, so the file the service reads does not depend on its working directory (vault BACKLOG
# #2626). Never empty here: the install refuses above when there is none to name.
if ($ServiceConfig) { $AppParams += " --service-config $(Format-QuotedPath $ServiceConfig)" }
if ($ProjectRoot) { $AppParams += " --project-root $(Format-QuotedPath $ProjectRoot)" }
# The paths stored outside the arguments: the log paths sit under -DataDir, and the SCM expands the
# image path, which names nssm.exe in -NssmDir. An empty $PythonExe is refused further down.
foreach ($stored in @($PythonExe, $AppDirectory, $DataDir, $NssmDir, $SecretsDir)) { Assert-NoNssmExpansion $stored }
# The secrets directory's lockdown replaces its access list with grants files inherit, and the
# engine refuses a file in it named for no setting. So it must be a folder of its own: not a
# volume root, a junction or a file, holding no folder, and not being, holding or inside a folder
# the service or Windows uses for anything else. Get-LockPathProblem is the -LockConfigDir rule.
$LogDir = Join-Path $DataDir "logs"
# The data directory's own rules (BACKLOG #6309, #4594), before anything acts: its lockdown grants
# the service account Modify on everything below it, so it must not reach the engine install, a
# volume, or anything a link points at. Get-DataDirProblem lists what it refuses and misses.
# The folders programs run from, which -DataDir may not be, sit inside or hold.
$DataNotWithin = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432,
    $(if ($env:ProgramData) { Join-Path $env:ProgramData "Microsoft" }))

# The folders -DataDir may sit below but never be or hold: ProgramData, where it lives by default,
# the profiles folder, and the checkout whose scripts administrators run elevated. -Config, whose
# modules administrators also run, through check and dryrun, as well as the service, is kept apart
# in both directions by -ConfigDir, with a message of its own.
$DataNotHolding = @($env:ProgramData, $(if ($env:PUBLIC) { Split-Path -Parent $env:PUBLIC }), $RepoRoot)

$dataProblem = Get-DataDirProblem -Path $DataDir -LogDir $LogDir -InstallRoot @($AppDirectory, $NssmDir, $(if ($BuildsInstall) { $DefaultInstallRoot }), $(if ($BuildsInstall -and $BasePython) { Split-Path -Parent $BasePython })) -NotHolding $DataNotHolding -NotWithin $DataNotWithin -ConfigDir $Config
if ($dataProblem) { throw "-DataDir '$DataDir' cannot be the data directory: $dataProblem. Nothing was changed." }
$SecretsHolds = @($DataDir, $LogDir, (Split-Path -Parent $DbPath), $Config, $NssmDir, $AppDirectory,
    $RepoRoot, (Join-Path $ValuesAnchor "environments"), $(if ($ServiceConfig) { Split-Path -Parent $ServiceConfig }))
# Inside any of those too: the data directory's backup would copy the plain files, and a folder
# -LockConfigDir locks refuses one that holds another folder.
$SecretsNotWithin = @($SecretsHolds) + @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)},
    $env:ProgramW6432, $(if ($env:ProgramData) { Join-Path $env:ProgramData "Microsoft" }),
    $(if ($env:PUBLIC) { Split-Path -Parent $env:PUBLIC }))
# A volume root in that list, such as the folder of a settings file at D:\, would refuse the whole
# volume; the root's own rule is the volume-root refusal above.
$SecretsNotWithin = @($SecretsNotWithin | Where-Object { $_ -and (Split-Path -Parent $_) })
$secretsProblem = if (Test-Path -LiteralPath $SecretsDir -PathType Leaf) { "it is a file" }
    else { Get-LockPathProblem -Path $SecretsDir -Holds $SecretsHolds -NotWithin $SecretsNotWithin -OnlyFolders @() -AllowMissing }
if (-not $secretsProblem) { $secretsProblem = Get-ReparsePointAncestor -Path $SecretsDir }
if (-not $secretsProblem) {
    # Another service's custody directory too (vault BACKLOG #3411): this lockdown would strip the
    # add-file grant its first start needs.
    $SecretsDirSharers = @(foreach ($named in @("MEFOR_SECRETS_DIRECTORY", "MEFOR_CUSTODY_DIRECTORY")) {
            Get-OtherServiceNamingPath -ServiceName $ServiceName -Name $named -Path $SecretsDir }) |
        Select-Object -Unique
    if ($SecretsDirSharers) {
        $secretsProblem = ("the service(s) $(@($SecretsDirSharers) -join ', ') name it, a folder inside " +
            "it, a folder around it, or a path this installer cannot compare with it, as their secrets " +
            "or custody directory, and the lockdown here could reach theirs. Pass -SecretsDir with a folder for " +
            "this service. A path this installer cannot compare is refused whatever -SecretsDir names, " +
            "so correct that service's MEFOR_SECRETS_DIRECTORY or MEFOR_CUSTODY_DIRECTORY instead")
    }
}
# Does the service already name this directory? Then it is a rerun's own directory, and its files
# are the operator's, so long as its owner is still the Administrators or SYSTEM every run sets.
# ANY OTHER DIRECTORY THAT ALREADY EXISTS IS REFUSED, NOT ADOPTED. Whoever made it, in ProgramData
# where anyone may, can hold a handle opened before a lockdown, and a handle keeps the WRITE_DAC it
# was granted; owning the folder is only one way to have it. Restricting the folder afterwards
# shuts nobody out, so the installer makes the directory itself, restricted from the start.
$SecretsDirNamed = [bool]$RegisteredSecretsDir -and ($RegisteredSecretsDir.TrimEnd('\') -eq $SecretsDir.TrimEnd('\'))
if (-not $secretsProblem -and (Test-Path -LiteralPath $SecretsDir)) {
    if (-not $SecretsDirNamed) {
        # A key file there, or a listing that fails, may be a store's only key (vault BACKLOG
        # #3411), so no remove is said then.
        $secretsKeyHeld = try {
            [bool]@(Get-ChildItem -LiteralPath $SecretsDir -Force -ErrorAction Stop |
                    Where-Object { $_.Name -in @("master.key", "handoff.key") }).Count
        } catch { $true }
        $secretsProblem = if ($secretsKeyHeld) {
            ("it already exists, the service does not name it, and it may hold master.key or " +
                "handoff.key, which may be the only copy of a store's key on this host. Leave every " +
                "key file in it where it is, and delete nothing: pass -SecretsDir naming a new " +
                "folder, and follow docs/SERVICE.md 'When a refusal names master.key or handoff.key'")
        } else {
            ("it already exists and the service does not name it. Remove it, check who made it, " +
                "and re-run the installer, which then makes it restricted")
        }
    } else {
        $owner = (Get-Acl -LiteralPath $SecretsDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne "S-1-5-32-544" -and $owner -ne "S-1-5-18") {
            $secretsProblem = ("the service names it, but its owner is now $owner, not the Administrators " +
                "each install sets, so it may not be the folder the install made. Check who made it")
        }
    }
}
if ($secretsProblem) {
    throw ("-SecretsDir '$SecretsDir' cannot be the secrets directory: $secretsProblem. Point it at " +
        "a folder of its own, such as the default '<DataDir>-secrets'.")
}

# Before the lock check below, which would report a missing -Config only as a folder it cannot read.
if (-not (Test-Path -LiteralPath $Config -PathType Container)) { throw "Config directory not found at: $Config" }

# --- what -LockConfigDir may lock (vault BACKLOG #2626) ------------------------------------------------
# Set-SecureConfigAcl re-owns everything below the folder it locks, so it must never reach these.
# A -Config that holds one, or is a volume root or a junction, is refused here, before anything
# acts. The value and settings folders are checked again where they are locked, below.
if ($LockConfigDir) {
    $LockKeepOut = @($DataDir, (Split-Path -Parent $DbPath), $NssmDir, $RepoRoot, $AppDirectory,
        $(if ($PythonExe) { Split-Path -Parent $PythonExe }), $env:SystemRoot, $env:ProgramFiles,
        ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData,
        # The profiles folder. PUBLIC sits in it whichever account runs this; USERPROFILE does not
        # when that account is SYSTEM.
        $(if ($env:PUBLIC) { Split-Path -Parent $env:PUBLIC }),
        $(if ($env:USERPROFILE) { Split-Path -Parent $env:USERPROFILE }))
    # Nothing under the Windows folder is a config folder.
    $LockNotWithin = @($env:SystemRoot)
    $configLockProblem = Get-LockPathProblem -Path $Config -Holds $LockKeepOut -NotWithin $LockNotWithin
    if ($configLockProblem) {
        throw ("-LockConfigDir will not lock the config directory '$Config': $configLockProblem. " +
            "Point -Config at a dedicated folder (docs/SERVICE.md 'Lock down the config directory " +
            "(CONFIG-2)').")
    }
}

if ($ServiceConfig -and -not (Test-Path -LiteralPath $ServiceConfig -PathType Leaf)) {
    throw "Service settings file not found at: $ServiceConfig"
}

# The folders `serve` checks at start besides -Config, each with the file in it: the value file's
# and the settings file's (vault BACKLOG #2626). The value folder is the default name only: a
# settings file that renames [environments].dir moves the value file, and the installer does not
# read the settings.
$ValueFolder = Join-Path $ValuesAnchor "environments"
$StartFolders = @()
if (Test-Path -LiteralPath $ValueFolder -PathType Container) {
    $StartFolders += [pscustomobject]@{ Path = $ValueFolder; NotWithin = @(); OnlyFolders = $null }
}
# The settings file's folder is wherever that file sits, and locking it reaches every folder below
# it. So it is locked only when it is MessageFoundry's own: Get-LockPathProblem's checks, not in
# the checkout, and holding no folder but -Config and the value folder. The value folder may sit
# in the checkout, as the config directory may: it is a folder of its own by name, and the
# windows-service-smoke CI leg locks the checkout's environments\ this way.
if ($ServiceConfig) {
    $StartFolders += [pscustomobject]@{
        Path = (Split-Path -Parent $ServiceConfig); NotWithin = @($RepoRoot); OnlyFolders = @($Config, $ValueFolder)
    }
}
$StartFolders = @($StartFolders | Where-Object { $_.Path.TrimEnd('\') -ne $Config.TrimEnd('\') })

# --- a file -LockConfigDir could not reset is refused before anything acts ----------------------------
# Reset-ConfigTreeAcl resets only a file whose name count it reads, so a file whose count cannot be
# read would keep its own entries under an install that went on. Each folder the lock would walk is
# read here: -Config, and each start folder Get-LockPathProblem clears now. The lock below judges
# the start folders again, after this install has made its own folders, and leaves unlocked, and
# named, a folder that judgment clears and this one did not, so it walks no folder unread here.
if ($LockConfigDir) {
    $LinkReadPaths = @($Config) + @($StartFolders | Where-Object {
            -not (Get-LockPathProblem -Path $_.Path -Holds $LockKeepOut `
                    -NotWithin (@($_.NotWithin) + $LockNotWithin) -OnlyFolders $_.OnlyFolders)
        } | ForEach-Object { $_.Path })
    foreach ($LinkReadPath in $LinkReadPaths) {
        $linkCountProblem = Get-ConfigLinkCountProblem -Path $LinkReadPath
        if ($linkCountProblem) {
            throw ("-LockConfigDir will not lock '$LinkReadPath': $linkCountProblem. Nothing was " +
                "changed (docs/SERVICE.md 'Lock down the config directory (CONFIG-2)').")
        }
    }
}

# --- key custody: [store].key_provider = 'host' (vault BACKLOG #3411, S3 slice B3c) --------------------
# On a rerun, a MEFOR_STORE_KEY_PROVIDER in the service's NSSM environment (AppEnvironmentExtra)
# wins over the settings file, as an environment variable does at start. No other environment is
# read here, the machine's included. The answer decides the account refusal below, made before
# anything acts, and whether the custody directory is made and named and -CustodyDir accepted.
# Get-SettingsKeyProvider says what it reads, and that the engine's refusals do not rest on it.
$RegisteredKeyProvider = Get-RegisteredEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_STORE_KEY_PROVIDER"
$HostCustody = if ($null -ne $RegisteredKeyProvider) { $RegisteredKeyProvider -ceq "host" }
               else { (Get-SettingsKeyProvider -Path $ServiceConfig) -ceq "host" }
# The environment check above leaves MEFOR_CUSTODY_DIRECTORY out because the installer writes it,
# but it writes it only under the host provider (BACKLOG #6310). Otherwise an earlier entry would
# outlive this reinstall unseen, and reach the engine again if the provider came back.
$StaleCustodyDir = Get-RegisteredEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_CUSTODY_DIRECTORY"
if (-not $HostCustody -and $null -ne $StaleCustodyDir) {
    if (-not $KeepServiceEnvironment) {
        throw ("'$ServiceName' is already registered with 'MEFOR_CUSTODY_DIRECTORY' in " +
            "AppEnvironmentExtra, which this reinstall would keep: it rewrites that entry only under " +
            "[store].key_provider = 'host', which it did not read. Remove the entry in the registry, " +
            "printing no value, as docs/SERVICE.md 'Start / stop / status' shows, or re-run with " +
            "-KeepServiceEnvironment to keep it. Nothing was changed.")
    }
    Write-Warning ("-KeepServiceEnvironment: '$ServiceName' keeps 'MEFOR_CUSTODY_DIRECTORY' in " +
        "AppEnvironmentExtra. It still reaches the engine at its next start.")
}
if ($HostCustody) {
    $custodyAccountProblem = Get-HostCustodyAccountProblem -ServiceAccount $ServiceAccount -AllowLocalSystem:$AllowLocalSystem
    if ($custodyAccountProblem) {
        $namedBy = if ($null -ne $RegisteredKeyProvider) {
            "the service's own environment sets MEFOR_STORE_KEY_PROVIDER=host"
        } else { "the settings file '$ServiceConfig' names [store].key_provider = 'host'" }
        $remedy = if ($ServiceAccount) { "Pass a -ServiceAccount of the service's own, or leave it and -AllowLocalSystem out" }
                  else { "Leave out -AllowLocalSystem" }
        throw ("$custodyAccountProblem, and $namedBy, a key provider whose custody refuses that " +
            "account, so the service would not start. $remedy to run as the virtual account " +
            "'NT SERVICE\$ServiceName' (docs/SERVICE.md 'Run as a least-privilege account').")
    }
}

# --- the custody directory (vault BACKLOG #3411, ADR 0214's 2026-11-22 amendment) --------------------
# Under the host provider the service's first start writes its own key file, master.key, beside the
# handoff provision-admin leaves, so it must add a file where those two live. A service that may add
# a file to the secrets directory may supply a secret-class setting (ADR 0214's amendment), and
# neither the installer nor the engine guarantees the service read only there (docs/SERVICE.md 'The custody directory under the host key
# provider' says which grants survive), so the key files do not rest on the service lacking that
# right. They get a directory of their own, named to the service as
# MEFOR_CUSTODY_DIRECTORY, which the engine reads in place of MEFOR_SECRETS_DIRECTORY for them.
# Judged here, before anything acts, by the secrets directory's rules; made, restricted
# (Set-CustodyDirAcl) and named once the account resolves, after the service is registered.
$CustodyDirNamed = $false
$CustodyDirMadeHere = $false
if (-not $HostCustody) {
    if ($CustodyDir) {
        throw ("-CustodyDir is used only under [store].key_provider = 'host', which this install " +
            "did not read from the service's environment or the settings file '$ServiceConfig'. " +
            "Leave -CustodyDir out, or set that provider first.")
    }
} else {
    $RegisteredCustodyDir = Get-RegisteredEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_CUSTODY_DIRECTORY"
    if ($RegisteredCustodyDir) { $RegisteredCustodyDir = ConvertTo-EngineStripped $RegisteredCustodyDir }
    if ($RegisteredCustodyDir -and ($RegisteredCustodyDir -match '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/])')) {
        $normal = ConvertTo-NormalPath $RegisteredCustodyDir
        if (-not $normal) {
            throw ("The service's MEFOR_CUSTODY_DIRECTORY, '$RegisteredCustodyDir', is not a usable path. " +
                "Pass -CustodyDir with the directory to use.")
        }
        $RegisteredCustodyDir = $normal
    }
    if ($CustodyDir) {
        $normal = ConvertTo-NormalPath (Resolve-AbsolutePath $CustodyDir)
        if (-not $normal) { throw "-CustodyDir '$CustodyDir' is not a usable path." }
        $CustodyDir = $normal
    }
    elseif ($RegisteredCustodyDir) {
        if ($RegisteredCustodyDir -notmatch '^([A-Za-z]:\\|\\\\[^\\])') {
            throw ("The service's MEFOR_CUSTODY_DIRECTORY, '$RegisteredCustodyDir', is not an absolute " +
                "path, and the engine refuses it. Pass -CustodyDir with the directory to use.")
        }
        $CustodyDir = $RegisteredCustodyDir
    } else {
        $DataParent = Split-Path -Parent $DataDir
        if (-not $DataParent) {
            throw "-DataDir '$DataDir' is a volume root, so the custody directory has no default. Pass -CustodyDir."
        }
        $CustodyDir = Join-Path $DataParent "$(Split-Path -Leaf $DataDir)-custody"
    }
    Assert-NoNssmExpansion $CustodyDir
    # The secrets directory's rules, with that directory added to what it must not be, hold or sit in.
    $CustodyDirNamed = [bool]$RegisteredCustodyDir -and ($RegisteredCustodyDir.TrimEnd('\') -eq $CustodyDir.TrimEnd('\'))
    $custodyProblem = Get-CustodyDirProblem -Path $CustodyDir -ServiceName $ServiceName `
        -Named:$CustodyDirNamed -Holds (@($SecretsHolds) + $SecretsDir) `
        -NotWithin (@($SecretsNotWithin) + $SecretsDir)
    if ($custodyProblem) {
        throw ("'$CustodyDir' cannot be the custody directory: $custodyProblem. Pass -CustodyDir " +
            "naming a new folder of this service's own, one that does not exist yet.")
    }
}

# An install that builds its root (vault BACKLOG #2626) resolves NSSM first. Resolve-Nssm's
# refusals, at least a -NssmPath off the pin, an -NssmDir others can write and a failed download,
# need no engine root, and one after the build would leave a built root that -EngineWheel then
# refuses to build over. Every later refusal acts on the service registration itself. The check
# below then reads the built root as it reads any install.
if ($BuildsInstall) {
    # AFTER the normalization, as the call below says.
    $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir
    Build-EngineInstall -InstallRoot $DefaultInstallRoot -Wheel $EngineWheel -WheelSha256 $EngineWheelSha256 `
        -RequirementsLock $RequirementsLock -LockSha256 $RequirementsLockSha256 -BasePython $BasePython `
        -Wheelhouse $Wheelhouse
    foreach ($built in @($PythonExe, $AppExe)) {
        if (-not (Test-Path -LiteralPath $built -PathType Leaf)) {
            throw "The build of '$DefaultInstallRoot' left no '$built'."
        }
    }
}

# Every install is checked, the default root and a passed -AppExe or -PythonExe alike, before
# anything else acts (vault BACKLOG #2626). A checkout's venv, which its developers can write, is
# refused.
$installProblem = Get-EngineInstallProblem -InstallRoot $AppDirectory -PythonExe $PythonExe -AppExe $AppExe
if ($installProblem) {
    # -EngineWheel refuses a root that exists, so after a build the first remedy is the reset.
    throw ("The engine install '$AppDirectory' is not administrator-only: $installProblem. Reset " +
        "an existing root's access list and owner, or delete it and build the default root with " +
        "-EngineWheel, as docs/SERVICE.md 'Install the engine where only administrators can write' shows.")
}

# AFTER the normalization: Resolve-Nssm copies nssm.exe into -NssmDir, and the service is registered
# with that path, so a relative one would be resolved against a different directory later. An
# install that built its root resolved it above, before the build.
if (-not $BuildsInstall) { $NssmPath = Resolve-Nssm -Provided $NssmPath -NssmDir $NssmDir }

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
New-Item -ItemType Directory -Force -Path $LogDir  | Out-Null
# Before the service is registered, so a -SecretsDir that cannot be made stops the install before
# anything acts on the service. Any folder above it that this makes is administrator-only, so a
# broad group cannot move it aside; one that already existed is the operator's (docs/SERVICE.md).
# The directory is created restricted, owner included, in one step (New-RestrictedDirectory says
# why one step, and refuses a folder someone made since the preflight), and must then be empty.
# The account's read is added once it resolves. A directory the service already names, and that
# still exists, is the operator's, and is left to that step.
$SecretsParent = Split-Path -Parent $SecretsDir
if (-not (Test-Path -LiteralPath $SecretsParent)) { New-AdminOnlyFolder -Path $SecretsParent }
if (-not $SecretsDirNamed -or -not (Test-Path -LiteralPath $SecretsDir)) {
    New-RestrictedDirectory -Path $SecretsDir
    $heldProblem = Get-SecretsDirHeldProblem -Path $SecretsDir
    if ($heldProblem) { throw "-SecretsDir '$SecretsDir' cannot be the secrets directory: $heldProblem." }
}
# The custody directory is made LATER, just before it is restricted and named to the service (vault
# BACKLOG #3411): a refusal between its making and its naming would leave a folder the service does
# not name, which the next run refuses.
# NB the data-dir + config-dir ACL lockdown is applied LATER, AFTER the service is registered and its
# ObjectName (run-as account) is set - see "ACLs" below. The default run-as is now a per-service VIRTUAL
# account (NT SERVICE\<ServiceName>, #224), whose SID does NOT resolve for icacls until the service
# exists, so the grants cannot run here in preflight (S4 ordering). The dirs are created now so NSSM has
# somewhere to write logs; they are locked down before the operator starts the service.

$StdoutLog = Join-Path $LogDir "service.out.log"
$StderrLog = Join-Path $LogDir "service.err.log"

# --- install -----------------------------------------------------------------

function Invoke-Nssm {
    <#
      Run nssm and FAIL CLOSED on a non-zero exit, naming the subcommand that failed.

      The failure message joins the arguments because for its ordinary call sites that is exactly what
      an operator needs ("nssm set MessageFoundry AppStdout ... failed (exit 3)"). One call used to pass
      the service-account password as a positional argument, and a joined message there put a
      cleartext password into the thrown message, the console, and the $Error record it leaves behind
      (BACKLOG #1573).

      NO CALL SITE PASSES -Secret NOW. The password call was `nssm set ObjectName`, which NSSM 2.24
      refuses for a virtual account, so the run-as account moved to Set-ServiceAccount, which carries
      its own #1573 guard (BACKLOG #2364). The parameter stays, with its tests, so that a future nssm
      call carrying a secret has a redacting form to use rather than a joined one.

      So the secret is a SEPARATE, NAME-ONLY parameter and the message is built from $NssmArgs, which
      never holds it. The redaction is therefore a property of how the message is CONSTRUCTED - there
      is no code path anywhere that assembles a string containing the password and filters it after the
      fact, which is the version that leaks the first time somebody adds a second message.

      -Secret is name-only because $NssmArgs declares Position = 0: with an explicit position on the
      remaining-arguments parameter, PowerShell stops binding the unpositioned ones positionally, so
      `Invoke-Nssm set $ServiceName ...` still binds every token to $NssmArgs. Measured on Windows
      PowerShell 5.1.26100 (the host CI runs these scripts on) and on PowerShell 7.

      $LASTEXITCODE IS CLEARED FIRST, AND A MISSING ONE IS A FAILURE. It is a session-wide variable
      that a failed LAUNCH never writes, so a check written after one reads whatever the PREVIOUS
      native command left. Whether that is reachable depends on the host, and on Windows it is not:
      measured 2026-09-18 on PowerShell 7.6.6 and Windows PowerShell 5.1.26100, a present-but-
      unrunnable nssm.exe raises a TERMINATING ApplicationFailedException and this line is never
      reached. On Linux it IS reachable - observed on this branch's ubuntu CI leg, where PowerShell
      resolved a non-executable file, failed to start it, wrote a NON-terminating error, and ran
      straight on to the check with $LASTEXITCODE never set.

      So the clear buys two things on every host: the code reported is unambiguously the one THIS
      call produced, and an absent one is named rather than printed as `failed (exit )`.
    #>
    param(
        # A trailing argument that must never reach a message, a transcript, or an $Error record.
        # Appended to the nssm command line as the LAST argument; the failure message shows a
        # placeholder in its place.
        [string]$Secret,
        [Parameter(Position = 0, ValueFromRemainingArguments = $true)]$NssmArgs
    )
    $hasSecret = $PSBoundParameters.ContainsKey('Secret')
    # Built BEFORE the call, from the non-secret arguments only.
    $shown = @($NssmArgs)
    if ($hasSecret) { $shown += '<redacted>' }
    # Each argument escaped for this host, so a quote or a trailing backslash reaches nssm as it
    # is on Windows PowerShell 5.1 too (vault BACKLOG #2626).
    $legacy = Test-LegacyNativeArgumentPassing
    $sent = @($NssmArgs | ForEach-Object { ConvertTo-NativeArgument "$_" -Legacy:$legacy })
    $global:LASTEXITCODE = $null
    if ($hasSecret) { & $NssmPath @sent (ConvertTo-NativeArgument $Secret -Legacy:$legacy) }
    else { & $NssmPath @sent }
    $exit = $LASTEXITCODE
    if ($null -eq $exit) {
        throw ("nssm $($shown -join ' ') failed (no exit code: '$NssmPath' did not run)")
    }
    if ($exit -ne 0) { throw "nssm $($shown -join ' ') failed (exit $exit)" }
}

# BEGIN Stop-ServiceAndConfirm (kept byte-identical with uninstall-service.ps1; guarded by
# tests/test_service_install_manifest.py, which fails if the two copies drift)
function Stop-ServiceAndConfirm {
    <#
      Stop the service and CONFIRM from the SCM that it actually stopped. Returns $true when the
      service is Stopped (or gone); $false when it is still running. Throws when the SCM cannot be
      read, since that says neither.

      Neither half of this existed before (BACKLOG #1558), and neither half is enough on its own.

      THE EXIT CODE, AND WHY THE OLD try/catch WAS NOT THE GUARD IT LOOKED LIKE. The previous call
      was `try { & $NssmPath stop $ServiceName 2>&1 | Out-Null } catch { }`. Measured on both hosts:
      under PowerShell 7.6.6 a non-zero native exit raises nothing, so the catch never fired and the
      failure was simply unnoticed; under Windows PowerShell 5.1.26100 - the host CI runs these
      scripts on - the `2>&1` MERGE turned nssm's stderr into a terminating RemoteException, which
      the empty catch then swallowed, AND left $LASTEXITCODE at -1 because the pipeline aborted
      before nssm's real exit code was recorded. So an exit-code check written after a merged
      capture would have been unreachable on the very host that matters. This calls nssm BARE: its
      output goes to the operator instead of Out-Null, no redirection wraps the error stream, and
      $LASTEXITCODE is the true exit code on both hosts.

      AND A MISSING EXIT CODE IS NOT A ZERO. $LASTEXITCODE is session-wide and a failed LAUNCH never
      writes it, so a check written after one reads whatever the PREVIOUS native command left. The
      catch above covers the hosts where such a failure is TERMINATING - measured 2026-09-18 on
      PowerShell 7.6.6 and Windows PowerShell 5.1.26100, a present-but-unrunnable nssm.exe raises
      ApplicationFailedException and lands there. It does NOT cover the hosts where the failure is
      non-terminating: observed on this branch's ubuntu CI leg, where execution ran straight past the
      catch with $LASTEXITCODE never set and the warning printed `exited ` with nothing after it. So
      the variable is cleared first and a $null afterwards is treated as the catch treats a throw:
      nssm did not run, say so, and stop through the SCM instead.

      THE RE-READ. An exit code is still not enough. `nssm stop` can exit 0 while the process is
      still shutting down - the engine drains connections for up to AppStopMethodConsole ms - and
      the caller's next step (rewriting the configuration, or removing the registration) then runs
      against a service that is still running. So the status is polled back from the SCM and the
      caller is told what it is, rather than assuming.

      NSSM'S STDOUT GOES TO THE HOST, NOT INTO THE RETURN VALUE. This function's contract is a single
      boolean, and a bare call puts everything nssm prints on stdout into the function's output
      stream ahead of it. The caller then holds an ARRAY, and `if (-not $stopped)` on a multi-element
      array is $false however the stop actually went - so the "still running" warning the whole
      function exists to raise is skipped exactly when nssm had something to say. Measured
      2026-09-18 on PowerShell 7.6.6 and Windows PowerShell 5.1.26100 against a stub that prints one
      stdout line: bare returns 2 objects, `| Out-Host` returns 1. Out-Host and not Out-Null because
      the operator still needs to read it, and not a redirection, which is what broke the old form.
      $LASTEXITCODE survives the pipe on both hosts (measured, same run).
    #>
    param(
        [Parameter(Mandatory)][string]$ServiceName,
        # Empty when nssm is unavailable; the stop then goes through the SCM instead.
        [string]$NssmPath,
        [int]$TimeoutSeconds = 30
    )
    # EXACTLY THIS SERVICE, NEVER ONE WHOSE DISPLAY NAME IS $ServiceName (BACKLOG #5402). Get-Service
    # and Stop-Service -Name also match a service's DISPLAY name, and the name pattern every caller
    # validates against allows a space, so 'Windows Time' passes it and -Name resolves it to W32Time.
    # The pattern keeps wildcards out; only this filter keeps a display name out. -eq and not -ceq,
    # because the SCM compares service names without case. What is stopped is the object this
    # returned (-InputObject), never a name a cmdlet resolves again.
    #
    # ONLY "NO SUCH SERVICE" READS AS GONE. Any other failure to read the SCM throws: it says nothing
    # about whether the service still runs, and the caller would reconfigure or remove it as stopped.
    $exact = {
        try { $found = @(Get-Service -Name $ServiceName -ErrorAction Stop) } catch {
            if ("$($_.FullyQualifiedErrorId)" -like 'NoServiceFoundForGivenName,*') { return }
            throw ("Could not read '$ServiceName' from the SCM ($($_.Exception.Message)), so " +
                "whether it is still running is not known. Nothing was changed after this read.")
        }
        $found | Where-Object { $_.Name -eq $ServiceName } | Select-Object -First 1
    }
    $target = & $exact
    # Nothing by that exact name means nothing to stop, so neither nssm nor the SCM is asked to stop
    # anything: each would resolve the name again, and either can take it as a display name.
    if (-not $target) { return $true }
    if ($NssmPath) {
        $launched = $true
        $global:LASTEXITCODE = $null
        try { & $NssmPath stop $ServiceName | Out-Host } catch {
            $launched = $false
            Write-Warning ("Could not run '$NssmPath' to stop '$ServiceName' " +
                "($($_.Exception.Message)). Falling back to the SCM.")
            Stop-Service -InputObject $target -Force -ErrorAction SilentlyContinue
        }
        $exit = $LASTEXITCODE
        if ($launched -and $null -eq $exit) {
            $launched = $false
            Write-Warning ("'$NssmPath' left no exit code, so nssm never ran and '$ServiceName' was " +
                "not stopped by it. Falling back to the SCM.")
            Stop-Service -InputObject $target -Force -ErrorAction SilentlyContinue
        } elseif ($launched -and $exit -ne 0) {
            Write-Warning ("nssm stop '$ServiceName' exited $exit (its message is above). " +
                "The service may still be running; the status is checked below.")
        }
    } else {
        Stop-Service -InputObject $target -Force -ErrorAction SilentlyContinue
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $svc = & $exact
        if (-not $svc) { return $true }
        if ($svc.Status -eq "Stopped") { return $true }
        if ((Get-Date) -ge $deadline) {
            Write-Warning ("Service '$ServiceName' is still '$($svc.Status)' $TimeoutSeconds " +
                "seconds after the stop was issued.")
            return $false
        }
        Start-Sleep -Milliseconds 500
    }
}
# END Stop-ServiceAndConfirm

# If the service already exists, reconfigure it in place (idempotent install).
# Detect via Get-Service rather than `nssm status` (which errors to stderr on a missing
# service and would abort under ErrorActionPreference=Stop). Only the service whose NAME is
# $ServiceName counts: -Name also matches a display name (BACKLOG #5402).
$ServiceExisted = [bool](@(Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) |
    Where-Object { $_.Name -eq $ServiceName })
if ($ServiceExisted) {
    Write-Host "Service '$ServiceName' exists - stopping and reconfiguring..."
    if (-not (Stop-ServiceAndConfirm -ServiceName $ServiceName -NssmPath $NssmPath)) {
        Write-Warning ("Reconfiguring '$ServiceName' while it is still running. NSSM writes the new " +
            "settings, but the RUNNING process keeps the old ones until it is restarted - so this " +
            "install can report success over a service that is still on the previous configuration, " +
            "including the previous run-as account and the previous paths. Stop it by hand and " +
            "re-run, or restart it once this finishes, and confirm with 'Get-Service $ServiceName'.")
    }
} else {
    Write-Host "Installing service '$ServiceName'..."
    Invoke-Nssm install $ServiceName $PythonExe
}

# THE REGISTRATION IS POINTED AT THE CHECKED COPY, QUOTED, AND READ BACK (BACKLOG #2364). `nssm set`
# never changes which nssm.exe the SCM starts: a fresh `nssm install` writes its own path unquoted,
# and a service from an earlier install may name any nssm.exe at all, where anyone could have
# changed it. Nothing here runs that earlier binary; the stop above went through the checked copy.
# On failure the service is set to Disabled before the throw, so a registration this script could
# not make safe does not start at the next boot.
try {
    Set-ServiceImage -ServiceName $ServiceName -Path $NssmPath
} catch {
    $why = $_.Exception.Message
    $disabled = Disable-RefusedService -ServiceName $ServiceName -Consequence "it cannot start from an unchecked image"
    throw "$why $disabled Remove it with .\uninstall-service.ps1 and re-run."
}

# The interpreter, with the options in $AppParams ahead of `-m messagefoundry` (vault BACKLOG #2701).
Invoke-Nssm set $ServiceName Application $PythonExe
Invoke-Nssm set $ServiceName AppParameters $AppParams
# Read back what nssm stored, where the service reads it at each start. Invoke-Nssm's escaping
# depends on how this host passes arguments, and a wrong guess would otherwise show only as a
# service that fails at its first start (vault BACKLOG #2626). nssm stores it as an expandable
# string, so it is read unexpanded. On a mismatch the service is set to Disabled first, as above.
$storedParams = (Get-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters" `
    -ErrorAction Stop).GetValue('AppParameters', $null, 'DoNotExpandEnvironmentNames')
if ($storedParams -cne $AppParams) {
    $disabled = Disable-RefusedService -ServiceName $ServiceName -Consequence "it cannot start with arguments other than these"
    # Only a legacy host is a cause that a newer PowerShell fixes.
    $advice = if (Test-LegacyNativeArgumentPassing) { "Re-run this installer from PowerShell 7.3 or later." }
              else { "This host already escapes arguments for nssm, so re-running from it will not help; report both strings as an installer defect." }
    throw ("nssm stored the service's arguments as [$storedParams], not [$AppParams], so this host " +
        "passed them to nssm differently from what the installer expected. $disabled $advice")
}
Invoke-Nssm set $ServiceName AppDirectory $AppDirectory
Invoke-Nssm set $ServiceName DisplayName "MessageFoundry Engine"
Invoke-Nssm set $ServiceName Description "MessageFoundry HL7 v2 integration engine."
Invoke-Nssm set $ServiceName Start SERVICE_AUTO_START

# Logging: NSSM captures stdout/stderr to rotating files (we don't add file handlers
# in Python). Rotate when a stream passes ~10 MB.
Invoke-Nssm set $ServiceName AppStdout $StdoutLog
Invoke-Nssm set $ServiceName AppStderr $StderrLog
Invoke-Nssm set $ServiceName AppRotateFiles 1
Invoke-Nssm set $ServiceName AppRotateOnline 1
Invoke-Nssm set $ServiceName AppRotateBytes 10485760

# Graceful shutdown: send Ctrl+C and give uvicorn up to 15s to drain connections before
# NSSM escalates. Restart on unexpected exit, throttled to avoid crash-loops.
Invoke-Nssm set $ServiceName AppStopMethodConsole 15000
Invoke-Nssm set $ServiceName AppExit Default Restart
Invoke-Nssm set $ServiceName AppThrottle 5000

# Service logon account (DEPLOY-1, #224). The engine only needs to read -Config and read/write
# -DataDir, so LocalSystem grants far more than required and widens the blast radius of any compromise
# (e.g. a malicious config module). DEFAULT to a least-privilege per-service VIRTUAL account
# (NT SERVICE\<ServiceName>, no password) rather than LocalSystem; pass -AllowLocalSystem to run as
# LocalSystem intentionally. An explicit -ServiceAccount (a gMSA / dedicated user / a different virtual
# account) always wins over the default.
if (-not $ServiceAccount -and -not $AllowLocalSystem) {
    $ServiceAccount = "NT SERVICE\$ServiceName"
    Write-Host ("  Account: defaulting to the least-privilege virtual account '$ServiceAccount' (no " +
        "password). Pass -AllowLocalSystem to run as LocalSystem, or -ServiceAccount for a gMSA / " +
        "dedicated account instead (docs/SERVICE.md 'Least-privilege service account').")
}
# TWO VALUES, NEVER ONE (BACKLOG #1553). $RunAsObjectName is what the SCM is told to run the service as;
# $ServiceAccount stays "the account that needs an EXPLICIT ACL grant", and is EMPTY for LocalSystem.
# They must not be collapsed: Set-SecureDataDirAcl already grants *S-1-5-18, which IS LocalSystem, so
# adding a named "LocalSystem" grant is redundant and can make icacls exit non-zero.
$RunAsObjectName = if ($ServiceAccount) { $ServiceAccount } else { "LocalSystem" }

if ($ServiceAccount) {
    # gMSA preflight (#99): verify the account is installed + usable on this host, then grant it the
    # "Log on as a service" right BEFORE registering (setting the account does not grant it). Both steps
    # degrade gracefully on a non-domain box and never abort the install.
    if ((Test-LooksLikeGmsa -Account $ServiceAccount) -and -not $SkipGmsaPreflight) {
        Test-GmsaInstalled -Account $ServiceAccount
    }
    # EVERY named account needs SeServiceLogonRight, a password account too. This skipped password
    # accounts while `nssm set ObjectName` granted the right to them itself. Set-ServiceAccount goes
    # through the SCM, which grants nothing (BACKLOG #2364). Best-effort, and idempotent.
    Set-ServiceLogonRight -Account $ServiceAccount
    if ($ServiceAccountPassword) {
        # The SecureString goes to Set-ServiceAccount as it is. It becomes plaintext only inside that
        # function's one call to the SCM, and no message it builds can carry it (BACKLOG #1573).
        Set-ServiceAccount -ServiceName $ServiceName -Account $RunAsObjectName -Password $ServiceAccountPassword
    } else {
        # Virtual / managed accounts (e.g. "NT SERVICE\MessageFoundry", a gMSA) take no password, and
        # a gMSA keeps its trailing '$'. Through the SCM, because NSSM 2.24 refuses these outright.
        Set-ServiceAccount -ServiceName $ServiceName -Account $RunAsObjectName
    }
    Write-Host "  Account: $RunAsObjectName" -ForegroundColor Green
} else {
    # $ServiceAccount is empty only when -AllowLocalSystem was passed (the default above otherwise fills
    # it with the virtual account), so this branch is the explicit LocalSystem opt-out (#224).
    #
    # OBJECTNAME IS SET EXPLICITLY HERE, AND IT USED TO BE LEFT ALONE (BACKLOG #1553). The comment that
    # stood here said "leave ObjectName unset -> NSSM runs the service as LocalSystem", and that is
    # true only of a FRESH install. On a RERUN over a service already registered with another account,
    # not writing ObjectName leaves THAT account configured - and the ACL block below then locks the
    # data and config dirs to SYSTEM/Administrators, stripping the account the service is still
    # running as. The service loses write on its data dir and read on its config dir, and SEC-003
    # source-trust then refuses to load config at all. Writing it every time makes the run-as account
    # and the ACLs agree on every path.
    #
    # It also makes NSSM's create-time default irrelevant. Whether that default really is LocalSystem
    # was never measured; setting the value explicitly removes the need to know.
    Set-ServiceAccount -ServiceName $ServiceName -Account $RunAsObjectName
    Write-Warning ("Service will run as LocalSystem (most-privileged) - acknowledged via " +
        "-AllowLocalSystem. The default is now the least-privilege virtual account " +
        "'NT SERVICE\$ServiceName' (no password); prefer it or a gMSA for production. See docs/SERVICE.md " +
        "'Least-privilege service account'.")
}

# --- the service token: SID type and privilege list (vault BACKLOG #2702) -----------------------------
# Both are written on EVERY run and for EVERY account, after the account above. A rerun that moves
# the service to another account must not keep a restricted SID whose grants no longer match, and the
# privilege list must be the one this script chose. Get-ServiceSidTypeChoice says which accounts get
# the restricted SID and why the others do not.
$SidChoice = Get-ServiceSidTypeChoice -ServiceName $ServiceName -ServiceAccount $ServiceAccount `
    -Skip:$SkipRestrictedServiceSid
Set-ServiceTokenHardening -ServiceName $ServiceName -SidType $SidChoice.SidType -Privileges $ServicePrivileges
Write-Host ("  Token  : privileges limited to $($ServicePrivileges -join ', '). Windows removes " +
    "every other privilege of '$RunAsObjectName' when the service starts.")
if ($SidChoice.SidType -eq "restricted") {
    Write-Host ("  Token  : restricted service SID set. A grant to Users or Authenticated Users no " +
        "longer lets '$ServiceName' write. Grant '$ServiceAccount' by name on any other directory " +
        "the engine writes, such as a File connection's (docs/SERVICE.md 'Restrict the service " +
        "token').")
} elseif ($SidChoice.Reason -eq "switch") {
    Write-Warning ("The service SID type was set to 'none', not 'restricted' " +
        "(-SkipRestrictedServiceSid). '$ServiceName' can write wherever '$ServiceAccount' or a " +
        "group it belongs to can. See docs/SERVICE.md 'Restrict the service token'.")
} else {
    Write-Warning ("The service SID type was set to 'none', not 'restricted', because " +
        "'$ServiceName' runs as '$RunAsObjectName' and not as its own virtual account " +
        "'NT SERVICE\$ServiceName'. Under a restricted SID the grants written for another account " +
        "stop counting, and no run has shown what such a service then fails to write. " +
        "'$ServiceName' can write wherever '$RunAsObjectName' can. A SID type set by hand is " +
        "replaced on every run. See docs/SERVICE.md 'Restrict the service token'.")
}
# The lines above say what the REGISTRATION now holds. On a service that was already installed, the
# token may not follow until the host restarts: Microsoft documents a SID type change that way, and
# only a new service's first start has been measured (docs/SERVICE.md). So a re-install says so, and
# does not let the lines above read as the token in force. On EVERY re-install, not only the one
# that made the change: a second run before the restart finds the registration already as asked,
# and would otherwise print the lines above with no caveat. It makes no claim about what this run
# changed, because nothing here knows when the host last restarted.
if ($ServiceExisted) {
    Write-Warning ("'$ServiceName' was already installed. Windows may apply a changed SID type " +
        "only after the host restarts. If the token settings changed since the last restart, " +
        "restart the host to be sure they are in force.")
}

# --- ACLs: applied AFTER the service exists + ObjectName is set (S4 ordering, #224) ------------------
# A per-service virtual-account SID (NT SERVICE\<ServiceName>) does not resolve for icacls until the
# service has been created and its ObjectName assigned, so the data-dir + config-dir grants run HERE,
# not in preflight. This also keeps the DPAPI machine-key path startable: the run-as account must retain
# read on the data dir (+ key file) it needs at startup (#44 / WIN2025 S2.2) - a grant that can only name
# the account once its SID resolves. For a LocalSystem opt-out ($ServiceAccount empty) the grants lock
# the dirs to SYSTEM/Administrators only, which LocalSystem (= SYSTEM) can read/write.
#
# THESE GRANTS ARE ONLY CORRECT BECAUSE OBJECTNAME IS NOW WRITTEN ON EVERY PATH (BACKLOG #1553). They
# name $ServiceAccount, so "the account the ACLs are built for" and "the account the service actually
# runs as" have to be the same thing. That held on a fresh install and NOT on a rerun: a rerun with
# -AllowLocalSystem left the previous account configured while these three calls stripped its access -
# the data dir here, and the config dir below, where losing READ makes SEC-003 source-trust refuse to
# load config at all. $ServiceAccount stays EMPTY for LocalSystem on purpose; the LocalSystem grant is
# the *S-1-5-18 ACE Set-SecureDataDirAcl already writes, and naming "LocalSystem" as well is redundant
# and can make icacls exit non-zero.
#
# Harden the PHI sink (review H-13): NSSM writes the engine's stdout/stderr under $LogDir, so lock the
# data dir (logs inherit) down to SYSTEM/Administrators/(service account) - not world-readable.
Set-SecureDataDirAcl -Path $DataDir -Account $ServiceAccount
# What was already below it, the log directory and its files included (BACKLOG #6309).
$dataTreeRemoved = New-Object System.Collections.Generic.List[string]
$dataTreeProblems = @(Set-DataDirTreeAcl -Path $DataDir -LogDir $LogDir -Account $ServiceAccount -Removed $dataTreeRemoved)
if ($dataTreeRemoved.Count -gt 0) {
    Write-Warning ("The lockdown of '$DataDir' removed these grants from what was already in it: " +
        ($dataTreeRemoved -join '; ') + ". A feed, partner or tool that relied on one has lost that " +
        "access. Grant it again on the folder it needs, naming its own account rather than a broad " +
        "group, and outside the logs directory, which the lockdown resets on every run.")
}
if ($dataTreeProblems) {
    Write-Warning ("The lockdown of '$DataDir' did not reach everything already in it: " +
        ($dataTreeProblems -join '; ') + ". The engine's logs there can contain operational/PHI " +
        "detail (docs/PHI.md). Fix each by hand: remove a link itself, not what it points to, with " +
        "(Get-Item -LiteralPath '<path>' -Force).Delete() for a folder link, never Remove-Item -Recurse. " +
        "Delete a file only once 'fsutil reparsepoint query <path>' names it a symbolic link, with " +
        "(Get-Item -LiteralPath '<path>' -Force).Delete(): a " +
        "deduplicated, compressed or cloud file is a reparse point too, and holds data. An item whose " +
        "access list could not be changed or read may leave Administrators out: make Administrators " +
        "its owner with 'icacls <path> /L /setowner *S-1-5-32-544'. Then re-run.")
}
# The owner too, not only the DACL: the engine's store rule reads it (ADR 0183 Wave 0b).
Set-DataDirOwner -Path $DataDir
# The secrets directory (vault BACKLOG #2595 slice C, ADR 0214): the protected channel for every
# secret but the store key, which stays in its DPAPI key file. Created before the service was
# registered; restricted here, once the account resolves. An administrator adds one file per
# setting. The service is told where it is through its environment, which holds only the path.
# A directory left unrestricted is a refusal, and the service is registered by now, so it is
# disabled first, as the other refusals after registration are.
try { Set-SecretsDirAcl -Path $SecretsDir -Account $ServiceAccount }
catch {
    throw (Get-SecretsDirRefusalText -Message "$($_.Exception.Message)" -ServiceName $ServiceName)
}
try {
    $replacedSecretsDir = Set-ServiceEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_SECRETS_DIRECTORY" -Value $SecretsDir
    # A named directory is the same one in another spelling, never a replaced one: its files stay.
    if ($replacedSecretsDir -and -not $SecretsDirNamed) {
        Write-Warning ("The service's MEFOR_SECRETS_DIRECTORY named '$replacedSecretsDir' and now names " +
            "'$SecretsDir', as -SecretsDir asked. Leave a master.key or handoff.key in the old " +
            "directory where it is, and delete neither: either may be the only copy of a store's key " +
            "on this host, and docs/SERVICE.md 'When a refusal names master.key or handoff.key' says " +
            "how to go on. Copy each other file from the old directory, never move it: a moved file " +
            "keeps its old access list, not the new directory's. Then delete the old files you " +
            "copied, and remove the service account's grant there.")
    }
    Write-Host "  Secrets: '$SecretsDir', named to the service as MEFOR_SECRETS_DIRECTORY (docs/SERVICE.md)."
} catch {
    Write-Warning ("Could not name the secrets directory in the service's environment " +
        "($($_.Exception.Message)). Add MEFOR_SECRETS_DIRECTORY=$SecretsDir to its AppEnvironmentExtra " +
        "by hand, keeping the entries already there.")
}
# The custody directory (vault BACKLOG #3411, ADR 0214's 2026-11-22 amendment): the service's own
# grant there is read and add-file, so its first start can write master.key. A directory left
# otherwise is a refusal, and the service is disabled first, as above.
if ($HostCustody) {
    # Each refusal below removes the directory only when this run made it and it holds nothing
    # (Remove-CustodyDirMadeHere), so the re-run it asks for can make it again; any other
    # directory is left, and a re-run over a service that names it accepts it.
    #
    # Made here, restricted in one step as the secrets directory is, and then empty, since a key
    # file in it that this install did not see made would be read as the store's. Made this late,
    # just before it is named, so that a refusal earlier in the run leaves no folder behind.
    try {
        $CustodyParent = Split-Path -Parent $CustodyDir
        if (-not (Test-Path -LiteralPath $CustodyParent)) { New-AdminOnlyFolder -Path $CustodyParent }
        if (-not $CustodyDirNamed -or -not (Test-Path -LiteralPath $CustodyDir)) {
            # Read before the call, since CreateDirectory succeeds on a folder that is already
            # there, and set only once the call has read back the owner it asked for: a folder
            # someone made in between fails that read-back, and is not this run's to remove.
            $custodyExisted = Test-Path -LiteralPath $CustodyDir
            New-RestrictedDirectory -Path $CustodyDir -What "the custody directory"
            $CustodyDirMadeHere = -not $custodyExisted
            $custodyHeld = @(Get-ChildItem -LiteralPath $CustodyDir -Force -ErrorAction Stop)
            if ($custodyHeld.Count -ne 0) {
                throw ("-CustodyDir '$CustodyDir' cannot be the custody directory: it holds " +
                    "$($custodyHeld.Count) item(s) the installer did not put there, such as " +
                    "'$($custodyHeld[0].Name)'. Check who wrote them. Leave every key file in it " +
                    "where it is, and delete nothing: a master.key or handoff.key there may be the " +
                    "only copy of a store's key on this host. Then follow docs/SERVICE.md 'When a " +
                    "refusal names master.key or handoff.key'.")
            }
        }
    } catch {
        $removed = Remove-CustodyDirMadeHere -Path $CustodyDir -MadeHere:$CustodyDirMadeHere
        throw ("$($_.Exception.Message)$removed " +
            "$(Disable-RefusedService -ServiceName $ServiceName -Consequence 'it has no custody directory to write its store key file in')")
    }
    try { Set-CustodyDirAcl -Path $CustodyDir -Account $ServiceAccount }
    catch {
        $removed = Remove-CustodyDirMadeHere -Path $CustodyDir -MadeHere:$CustodyDirMadeHere
        throw ("$($_.Exception.Message)$removed Re-run the installer. " +
            "$(Disable-RefusedService -ServiceName $ServiceName -Consequence 'its first start cannot write its store key file as the custody directory needs')")
    }
    # A refusal, not a warning: unless the variable names this directory, the service reads its key
    # file elsewhere (at least the secrets directory, a custody directory an earlier install named,
    # or beside the store), so a key provision-admin mints here lands where the service does not look.
    $custodyNamingError = $null
    $replacedCustodyDir = $null
    try {
        $replacedCustodyDir = Set-ServiceEnvironmentValue -ServiceName $ServiceName -Name "MEFOR_CUSTODY_DIRECTORY" -Value $CustodyDir
    } catch { $custodyNamingError = $_.Exception.Message }
    if ($null -ne $custodyNamingError) {
        $removed = Remove-CustodyDirMadeHere -Path $CustodyDir -MadeHere:$CustodyDirMadeHere
        throw ("Could not name the custody directory in the service's environment " +
            "($custodyNamingError). Unless MEFOR_CUSTODY_DIRECTORY names it, the service looks for its " +
            "key file elsewhere, at least in the secrets directory, a custody directory an earlier " +
            "install named, or beside the store, so a key provision-admin mints here lands where " +
            "the service does not look.$removed " +
            "Re-run the installer. " +
            "$(Disable-RefusedService -ServiceName $ServiceName -Consequence 'it would not find its custody directory')")
    }
    if ($replacedCustodyDir -and -not $CustodyDirNamed) {
        Write-Warning ("The service's MEFOR_CUSTODY_DIRECTORY named '$replacedCustodyDir' and now " +
            "names '$CustodyDir', as -CustodyDir asked. The engine reads no key file from the old " +
            "directory. Leave every key file there where it is, and delete nothing: a master.key " +
            "or handoff.key there may be the only copy of a store's key on this host. Then follow " +
            "docs/SERVICE.md 'When a refusal names master.key or handoff.key'.")
    }
    Write-Host "  Custody: '$CustodyDir', named to the service as MEFOR_CUSTODY_DIRECTORY (docs/SERVICE.md)."
}
# The lockdown above removes Users and Authenticated Users, so a named account writes the data
# directory through its own grant. That grant is read back on the two directories the service must
# write (vault BACKLOG #2702). LocalSystem has no named grant: it writes through the SYSTEM entry.
# A warning, like the rest of the lockdown: the operator is told what would stop the first start,
# and how to fix it.
#
# THE STORE'S OWN DIRECTORY IS READ TOO, under the restricted SID, when -DbPath puts it outside the
# data directory, where this script grants nothing. A group grant there used to be enough; it no
# longer is, and the store, its generated certificate and its log spool all live beside the
# database. A network share is left out: the file server checks the account there, and a grant to
# this machine's service cannot exist on it.
if ($ServiceAccount) {
    $writeDirs = @($DataDir, $LogDir)
    $storeDir = Split-Path -Parent $DbPath
    # An unread spelling is not inside, so the read-back below still runs for it (BACKLOG #4594).
    $underData = (Get-PathContainment -Path $storeDir -Root $DataDir) -eq 'inside'
    if (($SidChoice.SidType -eq "restricted") -and -not $underData -and -not $storeDir.StartsWith('\\')) {
        $writeDirs += $storeDir
    }
    foreach ($dir in $writeDirs) {
        $problem = Get-WriteGrantProblem -Path $dir -Principal $ServiceAccount
        if ($problem) {
            Write-Warning ("The service would not be able to write '$dir': $problem. Grant " +
                "'$ServiceAccount' Modify there, inherited by files and folders: with icacls the " +
                "permission is written (OI)(CI)M.")
        }
    }
}
# Least-privilege (WP-11d): grant the run-as account read on the config dir so it can load the config
# modules / DPAPI key file (LocalSystem already has access). Config-source trust (SEC-003):
# -LockConfigDir strips inherited ACEs and locks the dir to SYSTEM/Administrators (+ the account, RX),
# satisfying the in-process guard that refuses a config dir/module any low-privilege principal can write.
# Without the switch we stay additive and WARN that the guard will refuse to load if an inherited write
# ACE survives.
# The folders `serve` checks at start besides -Config are listed in $StartFolders, before anything
# acts.
$UnlockedFolders = @()
# What the lock left unlocked only because the preflight read above could not vouch for it: a start
# folder that preflight did not walk, and a file whose name count read there but not at the lock.
# Each is named in the warnings below and then fails the install at its end: an earlier version of
# this lock locked or reset both, so the install must not report success over them.
$LockLeftUnread = @()
# Reset-ConfigTreeAcl's own wording for a file it reads as "unread", and only that one; read here
# and at the failure below, so the two cannot drift apart.
$UnreadCountProblem = "^how many names '(.+)' has could not be read, so its own entries"
if ($LockConfigDir) {
    $LockPaths = @($Config)
    foreach ($folder in $StartFolders) {
        $problem = Get-LockPathProblem -Path $folder.Path -Holds $LockKeepOut `
            -NotWithin (@($folder.NotWithin) + $LockNotWithin) -OnlyFolders $folder.OnlyFolders
        if ($problem) {
            $UnlockedFolders += "'$($folder.Path)' ($problem)"
        }
        elseif (-not @($LinkReadPaths | Where-Object {
                    # Read itself, or inside a folder the preflight walked, which read its counts too.
                    $_ -eq $folder.Path -or $folder.Path.TrimEnd('\').StartsWith(
                        $_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) })) {
            # Cleared only now, so its file name counts were not read before the install acted.
            $UnlockedFolders += ("'$($folder.Path)' (it could not be locked when the install began, so " +
                "the name counts of its files were not read before anything acted; re-run to lock it)")
            $LockLeftUnread += ("the start folder '$($folder.Path)', which the lockdown cleared only " +
                "at the lock, not when the install began, so the name counts of its files were not " +
                "read before anything acted")
        }
        else { $LockPaths += $folder.Path }
    }
    # Outermost first. The settings file's folder may hold -Config and the value folder, and its lock
    # resets everything below it to inherit, so each folder inside it is locked after it, not before.
    $ConfigLockProblems = @()
    foreach ($LockPath in @($LockPaths | Sort-Object { $_.TrimEnd('\').Length })) {
        $ConfigLockProblems += @(Set-SecureConfigAcl -Path $LockPath -Account $ServiceAccount)
    }
    # A count the lock reached and could not read: the preflight read every count present then, so
    # this file stopped reading since, or appeared since.
    foreach ($lockProblem in @($ConfigLockProblems | Select-Object -Unique)) {
        if ("$lockProblem" -match $UnreadCountProblem) {
            $LockLeftUnread += ("the file '$($Matches[1])', whose name count could not be read when " +
                "it was locked, so its own access list was not reset")
        }
    }
    if ($ConfigLockProblems) {
        # Read back, not assumed (BACKLOG #5562): the lockdown line would otherwise sit over a tree the
        # guard refuses to load.
        # Unique: a folder inside another lock path is walked by both locks.
        Write-Warning ("-LockConfigDir did not finish locking the config: " +
            (@($ConfigLockProblems | Select-Object -Unique) -join "; ") + ". The engine's source-trust " +
            "guard (SEC-003) refuses to load a config dir or module that an account other than " +
            "SYSTEM, an administrator or the run-as account can write, or whose owner is neither the " +
            "run-as account nor an administrator, so the service may refuse to start. Fix those by hand and re-run; see " +
            "docs/SERVICE.md 'Lock down the config directory (CONFIG-2)'.")
    } else {
        if ($LockPaths.Count -gt 1) {
            Write-Host ("  Start  : " + (($LockPaths | Select-Object -Skip 1 | ForEach-Object { "'$_'" }) -join ", ") +
                " locked the same way (vault BACKLOG #2626).")
        }
        $cfgGrantees = if ($ServiceAccount) { "SYSTEM/Administrators (F) + $ServiceAccount (RX)" }
                       else { "SYSTEM/Administrators (F)" }
        Write-Host "  Config : locked to $cfgGrantees; inheritance disabled (SEC-003)."
    }
} else {
    if ($ServiceAccount) { Set-ConfigReadAcl -Path $Config -Account $ServiceAccount }
    # Name BOTH refusal criteria. The owner arm (ADR 0036 Amendment A) is independent of the DACL, so
    # an operator who audits the ACL, finds no low-privilege write grant and starts the service can
    # still be refused - and this warning would have told them the ACL was the whole story.
    Write-Warning ("The config dir '$Config' still inherits its parent's ACL, and its OWNER has not " +
        "been set. The engine's in-process source-trust guard (SEC-003) will REFUSE to load if a " +
        "low-privileged principal (Everyone, Authenticated Users, Users, or any non-admin) has " +
        "write/modify on the dir or any *.py in it, AND separately if the dir's owner is neither the " +
        "run-as account nor an administrator it can resolve. A LocalService or NetworkService run-as " +
        "account does not count as the run-as account here, because other services share it. Re-run " +
        "with -LockConfigDir (which sets " +
        "both), or point -Config at a dedicated admin-owned dir; see docs/SERVICE.md " +
        "'Lock down the config directory (CONFIG-2)'.")
    $UnlockedFolders = @($StartFolders | ForEach-Object { "'$($_.Path)'" })
}
# The same two criteria as the config dir, for each start folder left as it was.
if ($UnlockedFolders) {
    Write-Warning ("This installer did not lock " + ($UnlockedFolders -join ", ") + ". 'serve' " +
        "checks the settings file and the value file at start, each with its folder, and refuses to " +
        "start when an account other than SYSTEM, an administrator or the run-as account can write " +
        "one, AND separately when one's owner is neither the run-as account nor an administrator. " +
        "A LocalService or NetworkService run-as account does not count as the run-as account for " +
        "either check, because other services share it. " +
        "Restrict them as docs/SERVICE.md 'Lock down the config directory (CONFIG-2)' shows.")
}
if ($ServiceAccount) {
    Write-Host "  ACLs   : granted read on '$Config'; read/write on '$DataDir' (docs/SERVICE.md)."
}

# --- WER crash-dump suppression (ADR 0152 Phase 0, opt-in) -------------------------------------------
# The engine applies the PROCESS-LOCAL half at every `serve` unconditionally. This is the MACHINE-POLICY
# half, which no process can set for itself; without it a LocalDumps-configured host can still write a
# full-memory dump of the engine - plaintext PHI, on disk, outside the store's encryption and retention.
if ($SuppressCrashDumps) {
    Set-CrashDumpSuppression -ImageNames (Get-CrashDumpImageName -PythonExe $PythonExe)
} else {
    Write-Host ("  Dumps  : WER crash-dump suppression NOT applied (pass -SuppressCrashDumps). The " +
        "engine suppresses what a process can suppress on its own, but if this host has WER LocalDumps " +
        "configured, a crash dump of the engine would contain plaintext PHI (docs/PHI.md).")
}

# -LockConfigDir left something unlocked that the preflight could not vouch for (above), so the
# install does not report success: it ends here, with a failing exit, once every other step has run.
if ($LockLeftUnread) {
    # As every refusal after the registration does, so the service does not start at the next boot
    # over what was left unlocked; the re-run sets it back to start automatically.
    $disabled = Disable-RefusedService -ServiceName $ServiceName -Consequence "it does not start at the next boot over what was left unlocked"
    # When this run built the engine install, the same arguments would be refused at the build check.
    $rerun = if ($BuildsInstall) {
        ("This run built the engine install with -EngineWheel, and that install now exists, so " +
            "-EngineWheel would refuse the re-run. Re-run this installer without -EngineWheel and " +
            "the options that go only with it (-EngineWheelSha256, -RequirementsLock, " +
            "-RequirementsLockSha256, -BasePython and -Wheelhouse), and otherwise with the same arguments")
    } else { "Re-run this installer with the same arguments" }
    throw ("-LockConfigDir left unlocked " + ($LockLeftUnread -join "; ") + ". See the warnings " +
        "above. $disabled ${rerun}: it reconfigures the service in place and locks the config again. Before it changes anything " +
        "it reads the name counts in -Config and in each start folder it can lock at that point, " +
        "so a count there that still cannot be read is refused then, with its cause and remedy " +
        "(docs/SERVICE.md 'Lock down the config directory (CONFIG-2)').")
}

Write-Host ""
Write-Host "Installed '$ServiceName'." -ForegroundColor Green
Write-Host "  Engine : $PythonExe $AppParams"
Write-Host "  Logs   : $StdoutLog"
Write-Host "           $StderrLog"
Write-Host ""
Write-Host "Next steps:"
# Start-Service needs no nssm.exe, so an operator following this never runs a copy nobody checked
# (BACKLOG #2364).
Write-Host "  Start-Service '$ServiceName'"
# The engine ALWAYS serves TLS (BACKLOG #1276 part A, ADR 0172): with no [api].tls_cert_file
# configured it mints a self-signed pair beside the store database on first start. So the health
# probe is https, and it must trust that certificate - printing the old plaintext `curl http://...`
# line told an operator to do the exact thing that no longer answers.
$GeneratedCert = Join-Path (Split-Path -Parent $DbPath) "api-generated-cert.pem"
# BACKLOG #8725: the API's default floor is TLS 1.3. curl.exe and Invoke-WebRequest use the Windows
# TLS stack, which has none on at least Windows Server 2019 and Windows 10, so a curl.exe line would
# fail the handshake on a healthy engine there. The engine's own interpreter brings its own TLS
# library and works on every supported version, so it is the one probe printed. It ignores any
# system proxy, so a proxy setting cannot send the loopback request off the machine.
# No client can dial a wildcard bind, so the probe dials its family's loopback, which the generated
# certificate names for that bind; an IPv6 literal goes in brackets, as a URL needs. The wildcard is
# read as an address, not a spelling, so '::0' and '0:0:0:0:0:0:0:0' map as '::' does.
$ProbeHost = $ListenHost
$ProbeAddress = $null
if ([System.Net.IPAddress]::TryParse($ListenHost, [ref]$ProbeAddress)) {
    if ($ProbeAddress.Equals([System.Net.IPAddress]::Any)) { $ProbeHost = "127.0.0.1" }
    elseif ($ProbeAddress.Equals([System.Net.IPAddress]::IPv6Any)) { $ProbeHost = "::1" }
}
if ($ProbeHost.Contains(":")) { $ProbeHost = "[$ProbeHost]" }
Write-Host ("  & `"$PythonExe`" -I -c `"import ssl, sys, urllib.request as u; ctx = " +
    "ssl.create_default_context(cafile=sys.argv[2]); print(u.build_opener(u.ProxyHandler({}), " +
    "u.HTTPSHandler(context=ctx)).open(sys.argv[1], timeout=10).read().decode())`" " +
    "https://${ProbeHost}:${Port}/health `"$GeneratedCert`"")
Write-Host ("           (that PEM is the placeholder pair the engine mints on first start. With your " +
    "own [api].tls_cert_file configured, verify against THAT chain instead - the generated pair is " +
    "never created.)")
Write-Host "  Stop:      Stop-Service '$ServiceName'"
Write-Host "  Uninstall: .\uninstall-service.ps1"
