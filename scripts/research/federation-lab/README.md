<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->
# Federation lab on MEFORHV01 (BACKLOG #274, ADR 0142 cells L6a, L9, L18)

**Nothing in this folder has run on MEFORHV01 or in any of its VMs.** It was written without access
to the host. Expect the first run to stop somewhere, and send back the STOP line it prints.

These scripts add what the three cells need to the **existing** lab domain `lab.mefor.internal`
under the Hyper-V host MEFORHV01. They build no forest and no VM, and they never start, stop,
checkpoint or reconfigure a VM, its disk or its switch. They do not touch the engine already
installed on APP01 (its service `MessageFoundry`, `C:\mefor\...`, `C:\mefor-stage\...` or port
8765): the lab engine lives in `C:\mefor-274lab` on the port you choose, and runs in a console
window, not as a service.

| File | Runs where | What it does |
|---|---|---|
| `Set-FederationLab.ps1` | MEFORHV01, elevated console, PowerShell 7 or 5.1 | Reaches DC01, ADFS01 and APP01 by PowerShell Direct. `-Plan` reads and prints every change; `-Undo` removes only what it made. |
| `C:\mefor-274lab\start-engine.ps1` | APP01 console, Windows PowerShell 5.1 | Written by the setup. Asks for the two secrets and runs the lab engine in that window. |
| `Run-274-LabCells.ps1` | APP01 console, Windows PowerShell 5.1 | Copied to `C:\mefor-274lab` by the setup. Read-only, guided run of L6a, L9, L18. |

## Why the browser must be on APP01

The engine's redirect URI is `https://localhost:<port>/ui/oidc/callback`. AD FS sends the browser
back to `localhost`, which is the machine the browser runs on. So sign in from a browser **on
APP01** (Hyper-V Manager, Connect). A browser on CLIENT01 would send the callback to CLIENT01.

## Before you start

- Pick a free port, for example 8775. The setup refuses a port that anything answers on.
- On a machine with internet access, build a wheelhouse for Windows x64, CPython 3.14: the
  `messagefoundry` and `messagefoundry-webconsole` wheels and every dependency, as `.whl` files in
  one folder. Copy it, and the python.org 3.14 x64 installer, onto MEFORHV01.
- Have a `lab.mefor.internal` domain administrator's password ready (`MEFORLAB\Administrator`).
  You type it at the prompt; it is never a parameter or a file, and no credential file on the host
  is read.
- APP01 and APP02 run the existing engine as an active-passive pair. `-Plan` prints the existing
  service's state and the cluster groups it can read on the engine VM, read only. If that shows
  APP01 holds the active role and you would rather not share it, pass `-EngineVm APP02`, and
  `-LabHost APP02` to the runner.
- The host cannot resolve lab names and does not need to. The engine VM must resolve the
  federation service name (AD FS reports it; `fs.lab.mefor.internal` was read on ADFS01) to a node
  that answers on 443: `-Plan` prints that test. If it fails, add
  `-AdfsAddressForHostsFile <address of ADFS01>` and the setup adds one marked hosts-file line on
  the engine VM, which `-Undo` removes.

## The commands, in order

1. **MEFORHV01, PowerShell started with Run as administrator.** Get the scripts from a clone of
   the engine repository (here `$HOME\mfsrc`), then plan:

   ```powershell
   if ([Environment]::MachineName -ne 'MEFORHV01') { Write-Host "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } else { $d = Join-Path $env:TEMP ('fedlab-' + [guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $d; $repo = Join-Path $HOME 'mfsrc'; git -C $repo fetch origin lab/274-hyperv-federation-lab; if ($LASTEXITCODE) { Write-Host 'STOP     git fetch failed, so the scripts could be stale; nothing ran' } else { foreach ($f in 'Set-FederationLab.ps1', 'Run-274-LabCells.ps1') { git -C $repo show "origin/lab/274-hyperv-federation-lab:scripts/research/federation-lab/$f" | Set-Content -Encoding utf8 -LiteralPath (Join-Path $d $f) }; if (@(Get-ChildItem -LiteralPath $d -Filter *.ps1 | Where-Object { $_.Length -gt 1000 }).Count -ne 2) { Write-Host 'STOP     the scripts did not arrive; nothing ran' } else { Set-Location $d; Write-Host "scripts in $d" } } }
   ```

   ```powershell
   .\Set-FederationLab.ps1 -Plan -EnginePort 8775 -AdminUser MEFORLAB\Administrator -Wheelhouse D:\fedlab\wheelhouse -PythonInstaller D:\fedlab\python-3.14-amd64.exe
   ```

   Success: it prints the domain, the AD FS farm (role, nodes, farm behaviour, service name, and
   whether the certificate chain built), the issuer read from AD FS's discovery document, then on
   the engine VM the existing engine and cluster state, the port check, the LDAPS check to DC01
   and the federation-name check, then `PLAN` lines for every change and `EXISTS` for what is
   already there. Nothing changes. If it prints `STOP`, nothing changed; send that line back.
   Send back the farm and engine-VM lines either way.

2. **MEFORHV01, same window.** The same command without `-Plan`. It asks for the lab users'
   password and the bind account's password. At the end it prints `CLIENT ID` and
   `CLIENT SECRET`. **Copy the secret now**: it is shown once and written nowhere.

3. **APP01 console, signed in as a LOCAL administrator of APP01, PowerShell started with Run as
   administrator.** Not a domain account: the lab store's key is held by the host key provider,
   which refuses an account that is not local to the machine. `C:\mefor-274lab` is readable by
   Administrators and SYSTEM only, hence the elevated window. Create the lab engine's first
   administrator. It asks for the bind password and the client secret (the config does not load
   without them), then for the administrator's password, and enrols an authenticator app. It
   mints the store key for the account you are signed in as, so run steps 3 to 5 as that same
   account:

   ```powershell
   C:\mefor-274lab\start-engine.ps1 -Mode ProvisionAdmin
   ```

4. **APP01 console, a second window.** `C:\mefor-274lab\start-engine.ps1`. It asks for the bind
   account's password and the client secret. Success: the engine starts and keeps running, and
   `https://localhost:<port>/ui/login` opens in a browser on APP01 (accept the engine's own
   self-signed certificate). Leave the window open. If it exits, send back its last lines.

5. **APP01 console, a third window.**

   ```powershell
   C:\mefor-274lab\Run-274-LabCells.ps1 -EnginePort 8775
   ```

   It walks you through binding jdoe and psmith (ADR 0184), then L6a, L9 and L18, and ends with
   `RESULT` lines and the JSON file they were saved to. Send back the `RESULT` and `NOTE` lines.

6. **Teardown (runbook cell L17), MEFORHV01.** Stop the engine window on APP01 (Ctrl+C), then:

   ```powershell
   .\Set-FederationLab.ps1 -Undo -Plan -EnginePort 8775 -AdminUser MEFORLAB\Administrator
   .\Set-FederationLab.ps1 -Undo -EnginePort 8775 -AdminUser MEFORLAB\Administrator
   ```

   It removes the marked users and groups, the UPN suffix if it added it (recorded on its OU), the
   OU once nothing else is in it, the AD FS application group, the root certificate and hosts-file
   line it added on the engine VM, the Python it installed and `C:\mefor-274lab`. Anything it did
   not make is reported and left alone; anything it could not remove is on a `HELD` line. It never
   creates or reverts a checkpoint: the VMs' checkpoints are yours to manage as a set.

A re-run of the setup refuses the port while the lab engine is running on it: stop the engine
window first. To change the port after AD FS was set up, run `-Undo -Part Adfs`, then the setup
with the new port, and copy the new secret.

## What it decides for you, and why

- **AD cmdlets run on DC01, AD FS cmdlets on ADFS01.** The setup reads the farm first. A WID farm's
  secondary node is refused with the primary's name; a farm that reports no sync role (as a
  SQL-backed farm may) is configured on the node you named.
- **The MFA gate is pointed at AD FS's password method** (`oidc_mfa_amr_values`), because this lab
  has no second factor. That is a lab-only setting; set it back to `["mfa"]` before cell L11. The
  Web API also issues a second, constant `amr` value, `mefor-lab-list`, because AD FS writes a
  one-value claim as a bare string and the engine reads an `amr` that is not a list as empty.
  Both are unmeasured on this farm.
- **psmith is smartcard-required and the lab issues no smart card**, so psmith probably cannot
  sign in at AD FS at all. L9 records that as INCONCLUSIVE rather than as a step-up result.
- **The AD FS certificate's root goes into LocalMachine\Root on APP01**, only if it is not there
  already. The engine's IdP and LDAPS hops both read the Windows machine store when no CA file is
  configured (`messagefoundry/auth/oidc_http.py`), and only at start, so restart the engine after
  a trust change.
- **Use a fresh InPrivate window for every principal.** Signing out of the engine does not end the
  AD FS session, so a reused window signs the next principal in as the last one. The setup does
  not change the farm's authentication policy.
- **The lab engine's config holds one file outbound that nothing routes to**, because the engine
  refuses to start with no connection at all.
