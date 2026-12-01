# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Stop and remove the MessageFoundry Windows service (NSSM).

.DESCRIPTION
    Stops the service (Ctrl+C, letting the engine drain connections) and removes its NSSM
    registration.

    IT RUNS NO nssm.exe (BACKLOG #2364). The Service Control Manager stops the service, which NSSM
    answers with the same Ctrl+C drain `nssm stop` asks for, and sc.exe removes the registration and
    the NSSM settings stored under it. Any nssm.exe this script could find would be one it has to
    trust as administrator, and the copy an older install cached under the data directory sits where
    the engine's own account can write.

    Removing the registration does NOT return the host to its pre-install state. The installer
    also grants a user right, writes access-control entries naming the run-as account, turns
    inheritance off on the data directory, keeps an NSSM binary, and (with -SuppressCrashDumps)
    writes machine-wide Windows Error Reporting keys. None of that is undone here by default, so
    this script reads the host before it removes the registration and prints an inventory of what
    it found still in place, with the command to clear each one.

    Two of them can be taken back on request, because both need elevation an operator may not have
    later: -RemoveLogonRight drops the "Log on as a service" right, and -RemoveAccountAces drops
    the run-as account's entry from the data and config directories, from the secrets directory
    the service names (vault BACKLOG #2595 slice C), and from the custody directory it names
    (vault BACKLOG #3411). On the custody directory that is the directory's own entry: a key file
    there keeps its own list, which names the account.

    The service SID type and the privilege list the installer sets are part of the registration,
    so they go with it. The script looks for the service's registry key after the removal, and the
    inventory says so when Windows has only marked the service for deletion.

    Run from an elevated (Administrator) PowerShell prompt.

.EXAMPLE
    .\uninstall-service.ps1

.EXAMPLE
    .\uninstall-service.ps1 -RemoveLogonRight -RemoveAccountAces
#>
[CmdletBinding()]
param(
    # The name install-service.ps1 accepts, and no other (BACKLOG #5402). It feeds Get-Service,
    # which expands wildcards in -Name, and the service's registry path, so the pattern refuses a
    # wildcard character such as "*" before either is read. The pattern is a literal copy,
    # pinned to messagefoundry/service_status.py by tests/test_net_helper_install_scripts.py.
    # THE PATTERN IS NOT THE WHOLE GUARD. It allows a space, so a DISPLAY name such as
    # 'Windows Time' passes it, and -Name matches a display name too. The exact-name filter below,
    # and the one in Stop-ServiceAndConfirm, are what keep that from resolving to another service.
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9 ._-]*\z', Options = 'None')][string]$ServiceName = "MessageFoundry",
    [string]$DataDir = "C:\ProgramData\MessageFoundry",
    # Opt-in: take the "Log on as a service" right back off the run-as account. Default OFF because
    # a SHARED account (a gMSA running several services, a dedicated user reused elsewhere) needs
    # the right for those too, and removing it stops them starting with error 1069. Safe for the
    # installer's default per-service virtual account, whose SID belongs to this service alone.
    [switch]$RemoveLogonRight,
    # Opt-in: remove the run-as account's access-control entry from the data directory and the
    # config directory, and from the secrets and custody directories the registration names. The
    # account is gone once the registration is, so the entry is orphaned -
    # but removing it is still a permission change on directories that may outlive this service.
    [switch]$RemoveAccountAces
)

$ErrorActionPreference = "Stop"

# EVERY native call in this script checks $LASTEXITCODE itself and decides what the code means - some
# throw, the two removals below warn and carry on. $PSNativeCommandUseErrorActionPreference turns a
# non-zero native exit into a TERMINATING error instead, which would make those warn-and-carry-on
# branches unreachable: the script would die part-way through the cleanup, after the registration was
# already gone and before the inventory printed. Measured on PowerShell 7.6.6: it defaults to $false,
# so the exposure is an operator whose profile sets it, or a future default flip. Set explicitly
# rather than relied on. Windows PowerShell 5.1 has no such variable; assigning it there is inert.
$PSNativeCommandUseErrorActionPreference = $false

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Removing a Windows service requires an elevated (Administrator) PowerShell."
}

# Detect via Get-Service (no stderr/Stop pitfalls like `nssm status` on a missing service), keeping
# only the service whose NAME is $ServiceName: -Name also matches a display name (BACKLOG #5402).
if (-not (@(Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) |
        Where-Object { $_.Name -eq $ServiceName })) {
    Write-Host "Service '$ServiceName' is not installed - nothing to do."
    return
}

# BEGIN Stop-ServiceAndConfirm (kept byte-identical with install-service.ps1; guarded by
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

function Get-ConfigDirFromAppParameters {
    <#
      Pull the --config value out of the command line NSSM stores as AppParameters.

      The uninstaller takes no -Config, so the config directory is only knowable by reading it back
      off the registration - and only BEFORE the registration is removed. Without it the notice can
      say an orphaned entry exists but not where, which is the half of an inventory an operator
      cannot act on.

      The installer quotes the path (it can contain spaces), so the quoted form is tried first; the
      bare form covers a registration written by hand. Returns an empty string when there is no
      --config, which is the honest answer - a guessed default would name a directory that may have
      nothing to do with this install.
    #>
    param([string]$AppParameters)
    if (-not $AppParameters) { return "" }
    $m = [regex]::Match($AppParameters, '--config\s+"([^"]*)"')
    if ($m.Success) { return $m.Groups[1].Value }
    $m = [regex]::Match($AppParameters, '--config\s+(\S+)')
    if ($m.Success) { return $m.Groups[1].Value }
    return ""
}

function Get-AccountResidueSpec {
    <#
      ONE RULE, TWO CALLERS: the notice that PRINTS a removal command and the switch that RUNS one.

      Written twice, they drift, and the script then tells an operator a command different from the
      one it ran itself - with nothing comparing the two. Returns both answers together:

        HasAccount  - whether the installer wrote named grants for this run-as account at all. It
                      writes them for everything except LocalSystem, which it covers with the
                      well-known SYSTEM SID instead. Decided on the SID, not the spelling: a
                      registration reading "NT AUTHORITY\SYSTEM" is the same account, and a name test
                      would let the removal strip *S-1-5-18 off the directory holding the logs and
                      the store. An unresolved SID counts as an account - over-reporting costs one
                      icacls read, under-reporting is the defect this file exists to fix.
        Principal   - how to spell that account for icacls. The SID form whenever one resolved,
                      because a deleted service's virtual account name no longer translates.
    #>
    param([string]$ServiceAccount, [string]$ServiceAccountSid)
    $has = [bool]$ServiceAccount -and
        ($ServiceAccount -ne "LocalSystem") -and
        ($ServiceAccountSid -ne "S-1-5-18")
    $principal = if ($ServiceAccountSid) { "*$ServiceAccountSid" } else { $ServiceAccount }
    return @{ HasAccount = $has; Principal = $principal }
}

function Get-UninstallResidueNotice {
    <#
      Build the inventory of what this uninstall leaves on the host (BACKLOG #1704).

      WHAT THIS REPLACES: one line reading "Logs and the message store were left in place." That is
      a COMPLETENESS CLAIM, and it was wrong in at least six ways - the installer also grants
      SeServiceLogonRight, writes an access-control entry for the run-as account on the data dir AND
      on the config dir, turns inheritance off on the data dir (and, with -LockConfigDir, on the
      config dir plus its owner), caches nssm.exe under the data dir, and with -SuppressCrashDumps
      writes machine-wide WER keys. An operator reading the old line would believe the host was back
      to where it started.

      EVERY LINE IS DRIVEN BY A FACT THE CALLER MEASURED, never by a default. A fact that could not
      be read produces no line and is named in -Unreadable instead, so the notice never asserts
      something nobody checked. The one bias is deliberate and stated: an account is treated as
      carrying access-control entries whenever the run-as account is not LocalSystem, because that
      is exactly when install-service.ps1 writes them. Over-reporting costs an operator one icacls
      read; under-reporting is the defect this function exists to fix.

      IT RETURNS LINES RATHER THAN PRINTING THEM so the content can be read back and tested. A
      function that writes to the host can only be checked by scanning the script's own text, and
      the text of an explanation is indistinguishable from the text of a message.
    #>
    param(
        [Parameter(Mandatory)][string]$ServiceName,
        [Parameter(Mandatory)][string]$DataDir,
        # The run-as account read off the registration. "LocalSystem" (or empty) means the installer
        # wrote no named grant, so there is no orphaned entry and no user right to report.
        [string]$ServiceAccount,
        # Resolved BEFORE the removal. Once the service is gone a per-service virtual account no
        # longer translates, so the SID is the spelling of the account that still works in icacls.
        [string]$ServiceAccountSid,
        [string]$ConfigDir,
        # The secrets directory read off the registration's MEFOR_SECRETS_DIRECTORY (vault BACKLOG
        # #2595 slice C). The installer grants the run-as account read there, with inheritance off.
        [string]$SecretsDir,
        # The custody directory read off MEFOR_CUSTODY_DIRECTORY (vault BACKLOG #3411). The installer
        # grants the run-as account read and add-file there, under the host key provider only.
        [string]$CustodyDir,
        # The key files found in it, master.key or handoff.key, read before the notice.
        [string[]]$CustodyFiles = @(),
        # The directory could not be read as there, so $CustodyFiles may be missing a key file: at
        # least a drive that is offline, which reads as absent without an error.
        [switch]$CustodyUnconfirmed,
        # Measured from the config dir's own ACL, not assumed from a switch this script never saw.
        [switch]$ConfigInheritanceStripped,
        # Path of the nssm.exe the registration starts, only when it is actually on disk.
        [string]$CachedNssm,
        # Image names found under the WER ExcludedApplications key.
        [string[]]$WerImages,
        # Image names with their own key under WER LocalDumps. A SEPARATE surface: Windows evaluates
        # it independently of the exclusion list, so clearing one leaves the other in force.
        [string[]]$WerLocalDumps,
        # What -RemoveLogonRight / -RemoveAccountAces already took back, so the notice reports the
        # host as it now IS rather than listing a residue this run just cleared.
        [switch]$LogonRightRemoved,
        # -RemoveLogonRight ran but could not look up a holder name, so whether the account still
        # holds the right is unknown: neither REMOVED nor "still holds" is true of it.
        [switch]$LogonRightUnproven,
        [switch]$DataAceRemoved,
        [switch]$ConfigAceRemoved,
        [switch]$SecretsAceRemoved,
        [switch]$CustodyAceRemoved,
        # Read AFTER the removal: the service's registry key is still there. Windows has only marked
        # the service for deletion, and the key holds the SID type and the privilege list the
        # installer set (vault BACKLOG #2702).
        [switch]$RegistrationPending,
        # Named where a read failed, so a thin notice is never mistaken for a clean host.
        [string[]]$Unreadable
    )

    # ONE rule for both, shared with the removal switches below. NOT named $principal: the script
    # scope already holds the WindowsPrincipal used by the elevation check, and shadowing that inside
    # a function is a trap for whoever edits next.
    $spec = Get-AccountResidueSpec -ServiceAccount $ServiceAccount -ServiceAccountSid $ServiceAccountSid
    $hasAccount = $spec.HasAccount
    $acePrincipal = $spec.Principal

    $lines = @("", "Still on this host after removing '$ServiceName':")

    # SAYS WHAT THE INSTALLER DID, NOT WHAT THE ACL NOW IS. Nothing here read that ACL, and the
    # installer's lockdown is best-effort - it warns and returns when icacls fails, and it can report
    # principals it could not strip. Asserting "access is SYSTEM and Administrators only" would put
    # the reader off a check they may still need, which is the same false-premise defect this whole
    # inventory exists to remove.
    $lines += "  Data directory   $DataDir"
    $lines += "                   Holds the log files and the message store. The installer turns"
    $lines += "                   inheritance off here and locks the directory to SYSTEM and"
    $lines += "                   Administrators; this script does not put that back, because"
    $lines += "                   turning inheritance back on would hand the parent directory's"
    $lines += "                   users read access to logs that can carry patient data. Read the"
    $lines += "                   permissions yourself before you rely on them: icacls `"$DataDir`""

    if ($RegistrationPending) {
        # The SID type and the privilege list are settings ON the registration, so removing it is
        # what takes them back. Said only when the key was read and found still there: a removal
        # that has not finished is the one case where they are still on the host.
        $lines += "  Registration     '$ServiceName' is marked for deletion, and its registry key is"
        $lines += "                   still there. Windows removes it when the last handle to the"
        $lines += "                   service closes, or at the next restart. Until then the key"
        $lines += "                   still holds the service SID type and the privilege list the"
        $lines += "                   installer set. They go with it; nothing else on this host"
        $lines += "                   carries them. Check with: sc.exe query `"$ServiceName`""
    }

    if ($SecretsDir) {
        $lines += "  Secrets dir      $SecretsDir"
        $lines += "                   The secrets directory the service read: any file in it holds"
        $lines += "                   a secret in plain text. This script leaves it and its files."
        $lines += "                   Delete them once nothing needs them, except master.key and"
        $lines += "                   handoff.key: either may be a store's only key on this host,"
        $lines += "                   so never delete either. See docs/SERVICE.md 'When a refusal"
        $lines += "                   names master.key or handoff.key'."
    }

    if ($CustodyDir) {
        $lines += "  Custody dir      $CustodyDir"
        $lines += "                   The custody directory the service read under the host key"
        $lines += "                   provider. This script leaves it and everything in it."
        $who = if ($ServiceAccount) { "'$ServiceAccount'" } else { "the account the service ran as" }
        foreach ($file in @($CustodyFiles)) {
            $lines += "                   $file holds the store's key, and may be its only copy on"
            $lines += "                   this host: never delete it. It keeps its own entry for $who,"
            $lines += "                   which -RemoveAccountAces does not take off the file."
        }
        if ($CustodyUnconfirmed) {
            # A drive that is offline reads as absent, so not finding a file proves nothing.
            $lines += "                   This script could not confirm what it holds. It may still"
            $lines += "                   hold master.key or handoff.key, the store's key and maybe"
            $lines += "                   its only copy on this host: never delete either."
        }
        $lines += "                   A reinstall refuses this directory while the new service does"
        $lines += "                   not name it: see docs/SERVICE.md 'When a refusal names"
        $lines += "                   master.key or handoff.key'."
    }

    if ($CachedNssm) {
        $lines += "  NSSM binary      $CachedNssm"
        $lines += "                   The copy the service was registered with. Any other service"
        $lines += "                   installed with the same -NssmDir runs it too, so delete it by"
        $lines += "                   hand only when none is left and you are not reinstalling."
    }

    if ($hasAccount) {
        if ($DataAceRemoved) {
            $lines += "  Data dir entry   REMOVED - '$ServiceAccount' no longer has an entry on $DataDir."
        } else {
            $lines += "  Data dir entry   '$ServiceAccount' still has read/write on $DataDir."
            $lines += "                   Remove it with:"
            $lines += "                     icacls `"$DataDir`" /remove:g `"$acePrincipal`""
        }

        if ($ConfigDir) {
            if ($ConfigAceRemoved) {
                $lines += "  Config dir entry REMOVED - '$ServiceAccount' no longer has an entry on $ConfigDir."
            } else {
                $lines += "  Config dir entry '$ServiceAccount' still has read on $ConfigDir."
                $lines += "                   Remove it with:"
                $lines += "                     icacls `"$ConfigDir`" /remove:g `"$acePrincipal`""
            }
        }

        if ($SecretsDir) {
            if ($SecretsAceRemoved) {
                $lines += "  Secrets entry    REMOVED - '$ServiceAccount' no longer has an entry on $SecretsDir."
            } else {
                $lines += "  Secrets entry    '$ServiceAccount' still has an entry on $SecretsDir."
                $lines += "                   Remove it with:"
                $lines += "                     icacls `"$SecretsDir`" /remove:g `"$acePrincipal`""
            }
        }

        if ($CustodyDir) {
            if ($CustodyAceRemoved) {
                $lines += "  Custody entry    REMOVED - '$ServiceAccount' no longer has an entry on $CustodyDir."
            } else {
                $lines += "  Custody entry    '$ServiceAccount' still has an entry on $CustodyDir."
                $lines += "                   Remove it with:"
                $lines += "                     icacls `"$CustodyDir`" /remove:g `"$acePrincipal`""
            }
        }

        if ($LogonRightRemoved) {
            $lines += "  Logon right      REMOVED - '$ServiceAccount' no longer holds 'Log on as a service'."
        } elseif ($LogonRightUnproven) {
            $lines += "  Logon right      UNPROVEN - a holder name of 'Log on as a service' could not be"
            $lines += "                   looked up, so '$ServiceAccount' may still hold the right."
            $lines += "                   Check it in secpol.msc under Local Policies, User Rights"
            $lines += "                   Assignment."
        } else {
            # NOT "re-run this script". The registration is gone by the time these lines print, and a
            # second run exits at the "is not installed - nothing to do" guard, so the switch has to
            # be passed on the uninstall run itself. Sending an operator back to a command that does
            # nothing is the same defect as the sentence this notice replaced.
            $lines += "  Logon right      '$ServiceAccount' still holds the 'Log on as a service' right"
            $lines += "                   (SeServiceLogonRight). Clear it in secpol.msc under Local"
            $lines += "                   Policies, User Rights Assignment. Next time, pass"
            $lines += "                   -RemoveLogonRight to this script on the uninstall run - it"
            $lines += "                   cannot clear it afterwards, because the account it names is"
            $lines += "                   only readable while the service is registered."
        }
    }

    if ($ConfigDir -and $ConfigInheritanceStripped) {
        # Inheritance is the only half that was MEASURED. Whether -LockConfigDir turned it off, and
        # who owns the directory, were not read - and a directory an operator hardened themselves
        # looks identical here. So this names the state and not its cause.
        $lines += "  Config dir ACL   $ConfigDir has inheritance turned off. install-service.ps1"
        $lines += "                   -LockConfigDir does that, and also sets the owner to"
        $lines += "                   Administrators; this script checked neither the cause nor the"
        $lines += "                   owner, and does not put either back, because nothing recorded"
        $lines += "                   what they were before. Read them yourself, and turn"
        $lines += "                   inheritance back on only if that was the state you started in:"
        $lines += "                     icacls `"$ConfigDir`" /inheritance:e"
    }

    $werAll = @(@($WerImages) + @($WerLocalDumps) | Where-Object { $_ } | Select-Object -Unique)
    if ($werAll.Count -gt 0) {
        $lines += "  Crash-dump keys  Windows Error Reporting keys for $($werAll -join ', ') under"
        $lines += "                   HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting."
        if ($WerImages) {
            $lines += "                     ExcludedApplications: $($WerImages -join ', ')"
        }
        if ($WerLocalDumps) {
            # Named separately because Windows evaluates the two independently: clearing the
            # exclusion list alone leaves the per-image dump overrides in force.
            $lines += "                     LocalDumps:           $($WerLocalDumps -join ', ')"
        }
        $lines += "                   install-service.ps1 -SuppressCrashDumps writes these, they"
        $lines += "                   apply to every process of those names on this host, and they"
        $lines += "                   are left on purpose: deleting them would switch crash dumps"
        $lines += "                   that can carry patient data back on. Remove them by hand if"
        $lines += "                   you want the host's original behaviour back."
    }

    if ($Unreadable -and $Unreadable.Count -gt 0) {
        $lines += ""
        $lines += "  This list covers what this script could read on this host. It could NOT read:"
        foreach ($u in $Unreadable) { $lines += "    - $u" }
        $lines += "  Check those by hand before you call the host clean."
    }

    return $lines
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

function Remove-ServiceLogonRight {
    <#
      Take SeServiceLogonRight back off $Sid, mirroring install-service.ps1's Set-ServiceLogonRight
      in reverse: export USER_RIGHTS, drop the SID from the row, re-import.

      IT TAKES THE ACCOUNT'S SID, which the caller resolves BEFORE the registration is removed. A
      per-service virtual account is named by the service; with the service gone the name no longer
      translates, so resolving $Account here would fail on exactly the default install. $Account is
      only compared as text with holder names; other holder names are resolved, as below.

      EXACT TOKEN MATCHING, for the reason the installer's grant states: a SID that is a string
      prefix of another (RID 110 against 1100) would make a substring test drop the wrong account's
      right. A holder written as a NAME (BACKLOG #5401) is dropped when it is $Account itself, or
      when it resolves to $Sid; every other holder name is looked up, and one that does not
      resolve is kept.

      IT REFUSES TO EMPTY THE ROW. If this SID is the only holder, writing back an empty
      SeServiceLogonRight takes the right away from every account the row covers, which on a real
      host includes the ones other services log on with. That is a far larger change than the one
      asked for, so it stops and says so instead.

      THE TWO SECEDIT FILES LIVE IN A FOLDER ONLY ADMINISTRATORS CAN CHANGE (BACKLOG #5563). They
      sat at fixed names in the user's TEMP, where a process of the same user at medium integrity
      could rewrite the policy between the export and the import and so change a machine-wide user
      right. New-SeceditWorkDirectory says where the folder goes and why.

      Returns $true only when secedit reported the re-import succeeded and every holder name in
      the row could be looked up.
    #>
    param(
        [Parameter(Mandatory)][string]$Account,
        [Parameter(Mandatory)][string]$Sid
    )
    try { $work = New-SeceditWorkDirectory } catch {
        Write-Warning ("A private folder for the secedit files could not be made ($($_.Exception.Message)), " +
            "so the 'Log on as a service' right for '$Account' was NOT removed. Clear it in " +
            "secpol.msc under Local Policies, User Rights Assignment.")
        return $false
    }
    $inf = Join-Path $work "remove.inf"
    $sdb = Join-Path $work "remove.sdb"
    try {
        # $LASTEXITCODE is session-wide and a failed LAUNCH never writes it, so it is cleared before
        # each call and a $null afterwards is treated as "secedit did not run" - the rule the nssm
        # calls in both scripts follow. install-service.ps1's Set-ServiceLogonRight clears it the
        # same way before its two secedit calls (BACKLOG #5401).
        $global:LASTEXITCODE = $null
        & secedit /export /areas USER_RIGHTS /cfg $inf | Out-Null
        if ($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $inf)) {
            Write-Warning ("secedit export failed (exit $LASTEXITCODE), so the 'Log on as a " +
                "service' right for '$Account' was NOT removed. Clear it in secpol.msc under " +
                "Local Policies, User Rights Assignment.")
            return $false
        }
        $lines = Get-Content -LiteralPath $inf
        $row = $lines | Where-Object { $_ -match '^\s*SeServiceLogonRight\s*=' } | Select-Object -First 1
        if (-not $row) {
            Write-Host "  Right  : no account holds SeServiceLogonRight; nothing to remove."
            return $false
        }
        $value = ($row -replace '^\s*SeServiceLogonRight\s*=', '')
        $held = @($value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        # A holder can be written as an account NAME rather than the '*SID' form, and the installer
        # counts such a name as held (BACKLOG #5401), so a name is this account when it is the
        # account's own name or resolves to its SID. A '*SID' token and a name that does not
        # resolve to this SID are kept. A name whose lookup fails with anything other than
        # IdentityNotMappedException, a trust failure for example, is kept too, and recorded: it
        # may be this account, so neither "does not hold" nor a removal can be reported while one
        # is left. $script:LogonRightUnproven tells the residue notice so. An unreachable domain
        # is not shown to land here: LSA may report its names as not mapped.
        $unread = @()
        $kept = @(foreach ($holder in $held) {
            if ($holder -eq ("*" + $Sid) -or $holder -eq $Sid) { continue }
            if ($holder.StartsWith('*')) { $holder; continue }
            if ($holder -eq $Account) { continue }
            try {
                $nameSid = ([Security.Principal.NTAccount]$holder).Translate(
                    [Security.Principal.SecurityIdentifier]).Value
            } catch [System.Security.Principal.IdentityNotMappedException] {
                $nameSid = $null
            } catch {
                $unread += "'$holder' ($($_.Exception.Message))"
                $holder
                continue
            }
            if ($nameSid -ne $Sid) { $holder }
        })
        $unreadNote = ("Could not look up the 'Log on as a service' holder(s) " +
            "$($unread -join ', '), so whether one of them is '$Account' is unknown; it was kept.")
        if ($kept.Count -eq $held.Count) {
            if ($unread) {
                $script:LogonRightUnproven = $true
                Write-Warning ("$unreadNote Nothing was removed, and '$Account' may still hold the " +
                    "right. Check it in secpol.msc under Local Policies, User Rights Assignment.")
                return $false
            }
            Write-Host "  Right  : '$Account' does not hold SeServiceLogonRight; nothing to remove."
            return $false
        }
        if ($kept.Count -eq 0) {
            Write-Warning ("'$Account' is the ONLY account holding 'Log on as a service' on this " +
                "host, so removing it would take the right from every service that logs on with " +
                "it. Left in place - clear it by hand in secpol.msc if that is really what you want.")
            return $false
        }
        # REBUILT LINE BY LINE, NOT WITH -replace. The replacement operand of -replace is .NET
        # substitution syntax, where '$' is a metacharacter: a holder token containing one - secedit
        # can export a gMSA or computer account by NAME, and those end in '$' - would be re-read as
        # $&, $+ or $$ and silently mangle a machine-wide user-right row on its way into
        # `secedit /configure`. A foreach carries the text through untouched.
        $new = foreach ($line in $lines) {
            if ($line -match '^\s*SeServiceLogonRight\s*=') {
                "SeServiceLogonRight = " + ($kept -join ',')
            } else { $line }
        }
        Set-Content -LiteralPath $inf -Value $new -Encoding Unicode
        $global:LASTEXITCODE = $null
        & secedit /configure /db $sdb /cfg $inf /areas USER_RIGHTS | Out-Null
        if ($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0) {
            Write-Warning ("secedit configure failed (exit $LASTEXITCODE), so the 'Log on as a " +
                "service' right for '$Account' was NOT removed. Clear it in secpol.msc under " +
                "Local Policies, User Rights Assignment.")
            return $false
        }
        if ($unread) {
            # Something was removed, but a holder left in the row may still be this account, so
            # the residue notice must not say it no longer holds the right.
            $script:LogonRightUnproven = $true
            Write-Warning ("$unreadNote The entries that are '$Account' were removed, but it may " +
                "still hold the right. Check it in secpol.msc under Local Policies, User Rights Assignment.")
            return $false
        }
        Write-Host "  Right  : removed SeServiceLogonRight from '$Account'." -ForegroundColor Green
        return $true
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Remove-AccountAce {
    <#
      Drop one principal's access-control entry from $Path - the reverse of the installer's grant.

      $Principal is the SID spelling ("*S-1-...") whenever the caller resolved one, because a
      deleted service's account name no longer translates and icacls would refuse it.

      /remove:g removes ALLOW entries only, so this can never widen access: the worst outcome is
      that nothing matched, which icacls reports as success. Returns $true only on a real exit 0.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Principal,
        [Parameter(Mandatory)][string]$What
    )
    # -LiteralPath: a character PowerShell would read as wildcard syntax, at least '[', ']' and the
    # backtick escape, is part of the -DataDir name, not a pattern (BACKLOG #5402).
    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Host "  ACEs   : $What '$Path' is gone; nothing to remove."
        return $false
    }
    $global:LASTEXITCODE = $null
    & icacls $Path /remove:g $Principal | Out-Null
    if ($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0) {
        Write-Warning ("Could not remove '$Principal' from the $What '$Path' (icacls exit " +
            "$LASTEXITCODE). Remove it by hand: icacls `"$Path`" /remove:g `"$Principal`"")
        return $false
    }
    Write-Host "  ACEs   : removed '$Principal' from the $What '$Path'." -ForegroundColor Green
    return $true
}

# --- read the host BEFORE the registration goes (BACKLOG #1704) -------------------------------------
# EVERY fact here stops being readable the moment the service is removed. The run-as account and the
# registered command line live in the service's own registry key, which `nssm remove` deletes; and a
# per-service virtual account (NT SERVICE\<ServiceName>, the installer's default) stops translating to
# a SID once the service it is named for is gone. Reading afterwards would produce an empty inventory
# that looks exactly like a clean host, which is the failure this whole change is about.
#
# IT RUNS FIRST because -DataDir is corrected from the registration below, before anything uses it.
#
# Nothing here throws. A read that fails is recorded in $unreadable and named in the notice, so a
# thinner list is never mistaken for a shorter one.
$unreadable = @()
$objectName = ""
$appParameters = ""
$appExe = ""
$appStdout = ""
$secretsDir = ""
$custodyDir = ""
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
try {
    $objectName = [string](Get-ItemProperty -LiteralPath $svcKey -Name ObjectName -ErrorAction Stop).ObjectName
} catch {
    $unreadable += ("the run-as account of '$ServiceName' ($($_.Exception.Message)) - check " +
        "'$DataDir' and your config directory for an orphaned entry, and secpol.msc for a stray " +
        "'Log on as a service' grant")
}
try {
    $params = Get-ItemProperty -LiteralPath (Join-Path $svcKey "Parameters") -ErrorAction Stop
    $appParameters = [string]$params.AppParameters
    $appExe = [string]$params.Application
    $appStdout = [string]$params.AppStdout
    # The secrets directory install-service.ps1 named to the service (vault BACKLOG #2595 slice C).
    # The last entry wins, as when NSSM builds the environment; names ignore case, as on Windows.
    $secretsEntry = @($params.AppEnvironmentExtra | Where-Object {
            $_ -and ([string]$_).StartsWith("MEFOR_SECRETS_DIRECTORY=", [StringComparison]::OrdinalIgnoreCase) }) |
        Select-Object -Last 1
    # Each value stripped as the engine strips it with Python's str.strip(), which also takes off
    # U+001C to U+001F that String.Trim() keeps, so this script and install-service.ps1's
    # ConvertTo-EngineStripped read one padded value as the same directory (vault BACKLOG #8198
    # item 35).
    $engineStrip = '^[\s\x1c-\x1f]+|[\s\x1c-\x1f]+$'
    if ($secretsEntry) { $secretsDir = $secretsEntry.Substring("MEFOR_SECRETS_DIRECTORY=".Length) -replace $engineStrip, '' }
    # The custody directory it names under the host key provider (vault BACKLOG #3411), the same way.
    $custodyEntry = @($params.AppEnvironmentExtra | Where-Object {
            $_ -and ([string]$_).StartsWith("MEFOR_CUSTODY_DIRECTORY=", [StringComparison]::OrdinalIgnoreCase) }) |
        Select-Object -Last 1
    if ($custodyEntry) { $custodyDir = $custodyEntry.Substring("MEFOR_CUSTODY_DIRECTORY=".Length) -replace $engineStrip, '' }
} catch {
    $unreadable += ("the registered command line of '$ServiceName' ($($_.Exception.Message)) - so " +
        "the config directory and the data directory below could not be checked against it")
}
$configDir = Get-ConfigDirFromAppParameters -AppParameters $appParameters
# A read that SUCCEEDS and yields nothing is not a clean result. Without this the config-dir lines are
# simply dropped and the notice looks complete, which is the defect this whole change is about.
if ($appParameters -and -not $configDir) {
    $unreadable += ("the config directory of '$ServiceName' - its registered command line carries no " +
        "--config, so the directory holding an entry for the run-as account cannot be named here")
}

# -DataDir IS A PARAMETER WITH A DEFAULT, AND A DEFAULT IS A GUESS. An install that used
# `-DataDir D:\mefor` leaves everything there, and an uninstall run without the same argument would
# name C:\ProgramData\MessageFoundry throughout - the wrong directory in the one report written to
# stop exactly that. The installer registers AppStdout as <DataDir>\logs\service.out.log, so the real
# directory is two parents up. An explicit -DataDir always wins: the operator who passed it knows.
if (-not $PSBoundParameters.ContainsKey('DataDir')) {
    if ($appStdout) {
        $derivedDataDir = Split-Path -Parent (Split-Path -Parent $appStdout)
        if ($derivedDataDir) { $DataDir = $derivedDataDir }
    } else {
        $unreadable += ("the data directory of '$ServiceName' - the inventory below names the " +
            "default '$DataDir', which is the wrong directory if the install used -DataDir")
    }
}

# The nssm.exe the registration starts, for the inventory only: nothing here runs it. Read before the
# removal, because the registration is where the path lives.
$cachedNssm = ""
try {
    $imagePath = [string](Get-ItemProperty -LiteralPath $svcKey -Name ImagePath -ErrorAction Stop).ImagePath
    $imageExe = if ($imagePath.Trim().StartsWith('"')) { ($imagePath.Trim() -split '"')[1] }
                else { $imagePath.Trim() }
    if ($imageExe -and (Test-Path -LiteralPath $imageExe)) { $cachedNssm = $imageExe }
} catch {
    $unreadable += ("the registered image path of '$ServiceName' ($($_.Exception.Message)) - so " +
        "the nssm.exe it was started with is not named below")
}

# WHICH ACCOUNTS CARRY A RESIDUE, DECIDED BY SID RATHER THAN BY SPELLING. The installer writes named
# grants for any run-as account except LocalSystem, which it covers with the well-known SYSTEM SID
# instead. "LocalSystem" is only ONE spelling of that account though - a registration written by hand
# or by another tool can read "NT AUTHORITY\SYSTEM" - and a name test would then let
# -RemoveAccountAces issue `/remove:g *S-1-5-18`, stripping the SYSTEM entry that Set-SecureDataDirAcl
# writes on EVERY install off the directory holding the logs and the store.
#
# A SID THAT DOES NOT RESOLVE IS TREATED AS AN ACCOUNT, deliberately. Over-reporting costs an operator
# one icacls read; under-reporting is the defect this function exists to fix.
$accountSid = ""
$hasAccount = $false
if ($objectName -and $objectName -ne "LocalSystem") {
    try {
        $accountSid = ([Security.Principal.NTAccount]$objectName).Translate(
            [Security.Principal.SecurityIdentifier]).Value
    } catch {
        $unreadable += ("the SID of '$objectName' ($($_.Exception.Message)) - the commands below " +
            "name the account instead, and icacls may refuse that name once the service is gone")
    }
}
# ONE rule, the same call Get-UninstallResidueNotice makes. Both the command the notice PRINTS and the
# command -RemoveAccountAces RUNS come from this, so they cannot disagree.
$accountSpec = Get-AccountResidueSpec -ServiceAccount $objectName -ServiceAccountSid $accountSid
$hasAccount = $accountSpec.HasAccount
$acePrincipal = $accountSpec.Principal

# Measured from the directory's own ACL, not inferred from a -LockConfigDir switch this script never
# saw. AreAccessRulesProtected is true exactly when inheritance has been turned off.
$configProtected = $false
if ($configDir) {
    try {
        $configProtected = [bool](Get-Acl -LiteralPath $configDir -ErrorAction Stop).AreAccessRulesProtected
    } catch {
        $unreadable += ("the permissions of the config directory '$configDir' " +
            "($($_.Exception.Message))")
    }
}

# WER suppression is by IMAGE NAME. The installer names the interpreter the service runs, which is
# the process that holds the PHI heap; an earlier installer also named the console-script launcher.
# Only images actually present in the registry are reported, so a host that never ran
# -SuppressCrashDumps gets no line.
#
# THE CANDIDATE NAMES ARE NOT PROBED ON DISK. An earlier version took python.exe only when it still
# existed beside the launcher, which made the inventory depend on whether the venv had already been
# deleted - and an operator decommissioning a box deletes it first. The registry is the thing that
# survives, so the registry is what is read.
#
# BOTH SURFACES, because Set-CrashDumpSuppression writes two and they are evaluated independently: an
# operator who clears ExcludedApplications alone still has per-image LocalDumps overrides in place.
$werRoot = "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting"
$werImages = @()
$werLocalDumps = @()
if ($appExe) {
    try {
        # The registered program is the interpreter now (vault BACKLOG #2701). The launcher's name
        # is still a candidate: an install made before that change suppressed dumps for it.
        $imageNames = @([IO.Path]::GetFileName($appExe), "python.exe", "messagefoundry.exe") |
            Select-Object -Unique
        $excludedKey = Join-Path $werRoot "ExcludedApplications"
        if (Test-Path $excludedKey) {
            $excludedProps = Get-ItemProperty -Path $excludedKey -ErrorAction Stop
            foreach ($image in $imageNames) {
                if ($null -ne $excludedProps.PSObject.Properties[$image]) { $werImages += $image }
            }
        }
        foreach ($image in $imageNames) {
            if (Test-Path (Join-Path $werRoot "LocalDumps\$image")) { $werLocalDumps += $image }
        }
    } catch {
        $unreadable += ("the Windows Error Reporting keys ($($_.Exception.Message)) - check them by " +
            "hand under '$werRoot' if you installed with -SuppressCrashDumps")
    }
} else {
    $unreadable += ("the Windows Error Reporting keys - the registered image path could not be read, " +
        "so nothing checked whether -SuppressCrashDumps left machine-wide keys under '$werRoot'")
}

Write-Host "Stopping '$ServiceName'..."
# The stop used to run without reading the status back, so the removal below proceeded over a
# service that might still be running (BACKLOG #1558). Stop-ServiceAndConfirm confirms it, and an
# empty -NssmPath means "stop through the SCM", which is the only way this script stops it now.
$stopped = Stop-ServiceAndConfirm -ServiceName $ServiceName -NssmPath ""
if (-not $stopped) {
    Write-Warning ("Removing the registration for '$ServiceName' while it is still running. Windows " +
        "marks the service for deletion but the PROCESS keeps running until it exits or the host " +
        "reboots, and it holds the message store and the log files open - so a reinstall can fail to " +
        "bind, and the store can be written by a service that no longer has a registration. Stop it " +
        "by hand (Stop-Service -Force, or taskkill) and confirm it is gone before reinstalling.")
}

Write-Host "Removing '$ServiceName'..."
# $LASTEXITCODE IS CLEARED FIRST HERE TOO, and this is the site where a stale read costs most. A
# failed LAUNCH never writes the variable, so it keeps the 0 an earlier native command left, and the
# check then passes and the script prints "Removed" over a registration that is still there. Unlike
# the lockdown, where Get-BroadAclResidue reads the result back, nothing here re-reads: this exit
# code is the ONLY evidence the removal happened, so it has to be this call's own.
$global:LASTEXITCODE = $null
& sc.exe delete $ServiceName | Out-Null
if ($null -eq $LASTEXITCODE) { throw "sc.exe delete did not run (it left no exit code)" }
if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed (exit $LASTEXITCODE)" }

Write-Host "Removed '$ServiceName'." -ForegroundColor Green

# THE SID TYPE AND THE PRIVILEGE LIST GO WITH THE REGISTRATION, AND THAT IS READ BACK (vault BACKLOG
# #2702). install-service.ps1 sets both on the registration and nowhere else, so deleting it is what
# reverses them. sc.exe exits 0 when Windows only MARKS a service for deletion, which it does while a
# handle to the service is open or its process is still running. The key, and both settings in it,
# then stay until that ends. So the key is looked for after the removal, and the inventory says so
# when it is still there. It is given a few seconds first: a removal that is only finishing is not
# one that was left behind, and reporting it as pending would send an operator after nothing.
$registrationPending = Test-Path -LiteralPath $svcKey
for ($i = 0; $registrationPending -and $i -lt 10; $i++) {
    Start-Sleep -Milliseconds 500
    $registrationPending = Test-Path -LiteralPath $svcKey
}

# --- the two residues an operator can hand back to this script (BACKLOG #1704) ----------------------
# Both run AFTER the registration is gone, against facts read BEFORE it: the service must not lose the
# right or the entry while it is still registered to use them.
#
# NOTHING ELSE IS TAKEN BACK, AND THAT IS A DECISION RATHER THAN AN OMISSION. Turning inheritance back
# on would hand the parent directory's principals read access to logs and a message store that can
# carry patient data, and nothing recorded what the permissions were before the installer changed
# them - so a "restore" would be inventing a state, not returning to one. The notice names those and
# gives the command, which leaves the choice with the operator who knows the host.
$logonRightRemoved = $false
$script:LogonRightUnproven = $false
$dataAceRemoved = $false
$configAceRemoved = $false
$secretsAceRemoved = $false
$custodyAceRemoved = $false
# Which key files the custody directory holds, so the notice names only those (vault BACKLOG #3411).
# A read that fails, such as a drive that is gone, must not stop the uninstall before its notice.
$custodyFiles = @()
# Test-Path reads an offline drive, or a folder this account cannot see, as absent without an
# error, so the notice keeps its warning unless the directory itself is read as there.
$custodyUnconfirmed = $false
if ($custodyDir) {
    try {
        $custodyUnconfirmed = -not (Test-Path -LiteralPath $custodyDir -PathType Container)
        $custodyFiles = @(foreach ($name in @("master.key", "handoff.key")) {
                if (Test-Path -LiteralPath ([IO.Path]::Combine($custodyDir, $name))) { $name } })
    } catch {
        $custodyUnconfirmed = $true
        $unreadable += ("the key files in the custody directory '$custodyDir' ($($_.Exception.Message)) " +
            "- check it for master.key and handoff.key, and do not delete either")
    }
}

if ($RemoveLogonRight) {
    if (-not $hasAccount) {
        Write-Host "  Right  : the service ran as LocalSystem, which was never granted the right."
    } elseif (-not $accountSid) {
        Write-Warning ("Cannot remove the 'Log on as a service' right: '$objectName' did not " +
            "resolve to a SID before the registration was removed. Clear it in secpol.msc under " +
            "Local Policies, User Rights Assignment.")
    } else {
        if ($objectName -ne "NT SERVICE\$ServiceName") {
            Write-Warning ("'$objectName' is not this service's own virtual account, so it may log " +
                "other services on as well. Removing the right stops those starting (error 1069). " +
                "Check what else uses it before you rely on this.")
        }
        $logonRightRemoved = Remove-ServiceLogonRight -Account $objectName -Sid $accountSid
    }
}

if ($RemoveAccountAces) {
    if (-not $hasAccount) {
        Write-Host "  ACEs   : the service ran as LocalSystem, so no named entry was ever written."
    } else {
        # $acePrincipal is the value the notice PRINTS, derived once above. Recomputing it here is
        # how a script comes to tell an operator a command different from the one it just ran.
        $dataAceRemoved = Remove-AccountAce -Path $DataDir -Principal $acePrincipal -What "data directory"
        if ($configDir) {
            $configAceRemoved = Remove-AccountAce -Path $configDir -Principal $acePrincipal -What "config directory"
        } else {
            Write-Warning ("The config directory could not be read off the registration, so its " +
                "entry for '$objectName' was left. Remove it with: icacls `"<config dir>`" " +
                "/remove:g `"$acePrincipal`"")
        }
        if ($secretsDir) {
            $secretsAceRemoved = Remove-AccountAce -Path $secretsDir -Principal $acePrincipal -What "secrets directory"
        }
        if ($custodyDir) {
            $custodyAceRemoved = Remove-AccountAce -Path $custodyDir -Principal $acePrincipal -What "custody directory"
        }
    }
}

Get-UninstallResidueNotice `
    -ServiceName $ServiceName `
    -DataDir $DataDir `
    -ServiceAccount $objectName `
    -ServiceAccountSid $accountSid `
    -ConfigDir $configDir `
    -SecretsDir $secretsDir `
    -CustodyDir $custodyDir `
    -CustodyFiles $custodyFiles `
    -CustodyUnconfirmed:$custodyUnconfirmed `
    -ConfigInheritanceStripped:$configProtected `
    -CachedNssm $cachedNssm `
    -WerImages $werImages `
    -WerLocalDumps $werLocalDumps `
    -LogonRightRemoved:$logonRightRemoved `
    -LogonRightUnproven:$script:LogonRightUnproven `
    -DataAceRemoved:$dataAceRemoved `
    -ConfigAceRemoved:$configAceRemoved `
    -SecretsAceRemoved:$secretsAceRemoved `
    -CustodyAceRemoved:$custodyAceRemoved `
    -RegistrationPending:$registrationPending `
    -Unreadable $unreadable |
    ForEach-Object { Write-Host $_ }
