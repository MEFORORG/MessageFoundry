<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors -->
# Federation lab for cells L6a, L9 and L18 (BACKLOG #274)

ADR 0142 moves from Proposed to Accepted only once lab cells L6a, L9 and L18 report. The cells are
defined in the vault runbook `docs/security/AD-FEDERATION-LAB-RUNBOOK.md`. These scripts run them
on the Hyper-V host MEFORHV01, in the existing lab domain `lab.mefor.internal`, per the owner
rulings of 2026-12-01: no new forest, no new VM.

**NOTHING HERE HAS RUN ON MEFORHV01 OR ON ANY LAB VM.** The pure logic and the engine's start on the
generated config are tested on a development box (`tests/test_federation_lab_scripts.py`). The
Active Directory, AD FS, Hyper-V and PowerShell Direct calls have not run anywhere. Step 2's
`-Action Plan` changes nothing and prints what it reads, so run it first and read it.

| File | Runs on | Does |
|---|---|---|
| `Setup-274Lab.ps1` | MEFORHV01, elevated | `-Action Plan`, `Apply`, `Undo`, `L18LegitOn`, `L18LegitOff`. Reaches DC01, ADFS01 and the engine VM by PowerShell Direct. |
| `Start-274LabEngine.ps1` | the engine VM (APP01 by default) | Starts the lab engine in the foreground, or runs `provision-admin` against its store. |
| `Run-274-LabCells.ps1` | the engine VM | The guided run of the bindings, L6a, L9 and L18. Writes the verdicts. |
| `lab274_api.py` | the engine VM, from the lab venv | `GET /health`, and `POST /users/directory` for the three test users. |

## What Apply adds, and what it never touches

`Setup-274Lab.ps1`'s header lists every addition and how Undo removes it. In short, it adds:

- users jdoe, asmith, psmith (smartcard required), the lookup account svc274lab and the L18
  attacker l18attacker (UPN `administrator@foreign.example`);
- the groups mefor-ops and mefor-admins, or reuses them and says so;
- the UPN suffix `foreign.example`;
- one AD FS application group, `mefor-274lab`;
- the folder `C:\mefor-274lab` on the engine VM, and the AD FS root in LocalMachine\Root only when
  that VM does not trust it yet.

It never starts, stops, reverts or checkpoints a VM. It never touches the existing
`MessageFoundry` service, the cluster, any pre-existing `C:\mefor*` path (its own
`C:\mefor-274lab` it creates and Undo removes) or port 8765. Pre-existing objects it does change
include at least:

- a reused group's member list;
- the forest's UPN suffix list;
- the engine VM's `LocalMachine\Root` certificate store, when that VM does not yet trust the AD FS
  root;
- the engine VM's hosts file, when you pass `-FederationAddress`.

Undo reverts each of these. `Setup-274Lab.ps1`'s header is the fuller list.

## The owner's commands, in order

Pick one engine port for the whole run, for example `18443`. It must not be 8765. The commands
below use `18443`. Replace it everywhere if you pick another.

The commands fetch commit `eab6fe564afee19819403351247f55c63cfd15a9` by its full SHA, in steps 1
and 2. The commit that wrote that SHA here changed only this README, so the scripts at the pinned
commit are the ones described here. Fetching by SHA still works after the branch is merged and
deleted.

### 1. Build the wheelhouse (a Windows box with Python 3.14 x64 and internet, such as MEFORDEV01)

The engine VM installs offline, from this folder only, with the lock's hashes.

```powershell
if ([Environment]::MachineName -ne 'MEFORDEV01') { Write-Host "STOP     this must run on MEFORDEV01, but this is $([Environment]::MachineName); nothing ran" } else { $sha = 'eab6fe564afee19819403351247f55c63cfd15a9'; $repo = 'D:\Code\MessageFoundry'; git -C $repo fetch origin $sha; $w = Join-Path $env:TEMP ('mefor-274-' + [guid]::NewGuid().ToString('N')); $src = Join-Path $w 'src'; $wh = Join-Path $w 'wheelhouse'; $null = New-Item -ItemType Directory -Path $src, $wh; git -C $repo archive --format=zip -o (Join-Path $w 'src.zip') $sha; Expand-Archive -LiteralPath (Join-Path $w 'src.zip') -DestinationPath $src; py -3.14 -m pip download --require-hashes -r (Join-Path $src 'requirements.lock') -d $wh; $dl = $LASTEXITCODE; py -3.14 -m pip wheel --no-deps $src -w $wh; $w1 = $LASTEXITCODE; py -3.14 -m pip wheel --no-deps (Join-Path $src 'packaging\messagefoundry-webconsole') -w $wh; $w2 = $LASTEXITCODE; Copy-Item -LiteralPath (Join-Path $src 'requirements.lock') -Destination $wh; if ($dl -ne 0 -or $w1 -ne 0 -or $w2 -ne 0) { Write-Host "STOP     pip failed (download exit $dl, engine wheel exit $w1, web console wheel exit $w2); this wheelhouse is NOT usable, read the errors above: $wh" } elseif ((Test-Path -LiteralPath (Join-Path $wh 'requirements.lock')) -and @(Get-ChildItem -LiteralPath $wh -Filter 'messagefoundry*.whl').Count -ge 2) { Write-Host "wheelhouse: $wh" } else { Write-Host "STOP     the wheelhouse is incomplete; read the errors above: $wh" } }
```

Success: it prints `wheelhouse: <folder>`, and that folder holds `requirements.lock`, a
`messagefoundry-*.whl` and a `messagefoundry_webconsole-*.whl` beside the dependency files. A
`STOP` line means a pip step failed, so do not copy that folder. Copy the folder to MEFORHV01, for
example to `D:\stage\mefor-274-wheelhouse`. Step 3 also checks it: Apply runs a pip dry run of the
offline install on the engine VM, with `-GuestPython`, and refuses before it changes anything if
the wheelhouse cannot satisfy it.

### 2. Fetch the scripts and run the plan (MEFORHV01, PowerShell 7 started with Run as administrator)

The scripts also run under Windows PowerShell 5.1.

```powershell
if ([Environment]::MachineName -ne 'MEFORHV01') { Write-Host "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } else { $sha = 'eab6fe564afee19819403351247f55c63cfd15a9'; $repo = Join-Path $HOME 'mfsrc'; git -C $repo fetch origin $sha; $d = Join-Path $env:TEMP ('fedlab-' + [guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $d; git -C $repo archive --format=zip -o (Join-Path $d 'lab.zip') $sha scripts/research/federation-lab; Expand-Archive -LiteralPath (Join-Path $d 'lab.zip') -DestinationPath $d; $lab = Join-Path $d 'scripts\research\federation-lab'; if (-not (Test-Path -LiteralPath (Join-Path $lab 'Setup-274Lab.ps1'))) { Write-Host 'STOP     the scripts did not arrive; nothing ran' } else { & (Join-Path $lab 'Setup-274Lab.ps1') -Action Plan -EnginePort 18443 } }
```

It asks once for the password of `MEFORLAB\Administrator`, for PowerShell Direct. It changes
nothing. Success: it prints the facts it read, then `changes Apply would make`, `notes`, and
`PLAN ONLY: nothing was changed`. A `refusals` block lists anything that stops Apply. The facts
include the AD FS farm level, the cluster groups and the port facts, and the Python versions the
`py` launcher finds on the engine VM. Choose the Python 3.14 path for step 3.

If `fs.lab.mefor.internal` does not answer from the engine VM, as it did not on 2026-10-07, the plan
refuses and says to pass `-FederationAddress` with ADFS01's address. Apply then adds one marked line
to the engine VM's hosts file, and Undo removes it. Hyper-V shows the address:
`(Get-VMNetworkAdapter -VMName ADFS01).IPAddresses`.

Steps 3 and 7 use `$lab` from this command, so run them in the same window, or run this command
again first.

### 3. Apply (MEFORHV01, the same window)

```powershell
if ([Environment]::MachineName -ne 'MEFORHV01') { Write-Host "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } else { & (Join-Path $lab 'Setup-274Lab.ps1') -Action Apply -EnginePort 18443 -Wheelhouse 'D:\stage\mefor-274-wheelhouse' -GuestPython 'C:\Program Files\Python314\python.exe' }
```

Add `-FederationAddress 192.0.2.10`, with ADFS01's real address in place of the example, if step 2
asked for it. It prints the plan again, then asks you to type `APPLY`. Then it asks for one password
for each of jdoe, asmith, svc274lab and l18attacker. They are synthetic lab passwords. You type the
svc274lab one again at every engine start.

**Copy the client secret when it appears.** Partway through, as soon as AD FS creates the
application, Apply prints a block headed `OIDC CLIENT SECRET` with the line `COPY THIS NOW; SHOWN
ONCE.`, then `Client id: <guid>` and `CLIENT SECRET: <value>`. Apply then carries on, so the block
scrolls up as the engine installs. **The client secret is shown once and stored nowhere.** The
engine asks for it at every start, so keep it with your other lab secrets. To get a new one, run
Undo, then Apply again.

Success: it ends with `APPLY DONE. Client id: <guid> (the secret was printed above)`.

### 4. Make the lab administrator (the engine VM console, signed in as `MEFORLAB\Administrator`)

Open Windows PowerShell on APP01 with **Run as administrator**, in VMConnect or a console session.
`C:\mefor-274lab` admits only SYSTEM and Administrators, so an unelevated window cannot read it and
the scripts stop with `holds no lab install`. Every command from here runs in such a window, and the
browser runs on APP01 too.

```powershell
if ([Environment]::MachineName -ne 'APP01') { Write-Host "STOP     this must run on APP01, but this is $([Environment]::MachineName); nothing ran" } else { powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\mefor-274lab\lab\Start-274LabEngine.ps1' -LabHost APP01 -EnginePort 18443 -Command ProvisionAdmin -Username lab274admin }
```

It asks for the client secret and the svc274lab password, then `provision-admin` asks for the new
administrator's password and enrols an authenticator app. Success: provision-admin reports the
account created.

### 5. Start the engine (APP01, a window you leave open)

```powershell
if ([Environment]::MachineName -ne 'APP01') { Write-Host "STOP     this must run on APP01, but this is $([Environment]::MachineName); nothing ran" } else { powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\mefor-274lab\lab\Start-274LabEngine.ps1' -LabHost APP01 -EnginePort 18443 }
```

Success: the log shows `Federated sign-in (OIDC) is ENABLED`, `Application startup complete.` and
`Uvicorn running on https://127.0.0.1:18443`. Stop it with Ctrl+C.

### 6. Run the cells (APP01, a second window)

```powershell
if ([Environment]::MachineName -ne 'APP01') { Write-Host "STOP     this must run on APP01, but this is $([Environment]::MachineName); nothing ran" } else { powershell.exe -NoProfile -ExecutionPolicy Bypass -File 'C:\mefor-274lab\lab\Run-274-LabCells.ps1' -LabHost APP01 -EnginePort 18443 }
```

It walks you through these steps:

- **Section B, the bindings.** ADR 0184 means a federated sign-in binds only to a row an
  administrator made. So the script creates the directory rows, the first sign-in is refused as
  not linked, and you link the `sub` the audit row shows. Then you issue an enrolment code, and the
  account enrols an engine authenticator.
- **L6a, L9 and L18.** For L18's legitimate leg it sends you to MEFORHV01 for
  `Setup-274Lab.ps1 -Action L18LegitOn`. Then you restart the engine with
  `-AlsoAllowUsernameDomain foreign.example`. Afterwards, run `L18LegitOff` and restart the engine
  without that option.

Success: it prints `RESULT ...` lines and saves them under `Documents\mefor-274-lab`. Send back only
the RESULT lines. They hold no password, but read them before you send them.

### 7. Undo (MEFORHV01, after Ctrl+C has stopped the engine on APP01)

```powershell
if ([Environment]::MachineName -ne 'MEFORHV01') { Write-Host "STOP     this must run on MEFORHV01, but this is $([Environment]::MachineName); nothing ran" } else { & (Join-Path $lab 'Setup-274Lab.ps1') -Action Undo -EnginePort 18443 }
```

Success: `UNDO DONE`. A line that says `LEFT` names an object without this lab's mark, which Undo
does not touch.

## What the engine warns about, and why it is not refused

`serve` starts on the generated config under `[security].enforcement = 'warn'`, the one loosening
it sets; the test starts the real engine on it. It does NOT pass under `enforce`: a PHI instance
then refuses to start without verified-TLS log forwarding to a collector on another host (ASVS
16.4.3), and the lab has no such collector. Do not copy this config to `enforce`. Under `warn`,
these remain warnings at least, and under `enforce` several would refuse:

- no off-box log forwarding;
- no CRL for the LDAPS and AD FS hops, so they run without revocation checking;
- no `[alerts]` channel for security notices;
- the placeholder TLS certificate, minted for 127.0.0.1, so the browser warns at
  `https://localhost`;
- `startup_directory_writable`, because the engine runs as an administrator.

Each is a lab-only gap. The engine VM holds synthetic data only.

These settings stay on, at their secure defaults:

- the store is encrypted with a DPAPI key file;
- File outbound connections are limited to one local folder (`[egress]`; the AD FS and LDAPS hops
  are pinned by `[auth]`, not by `[egress]`);
- the console admits loopback clients only;
- `[auth].require_mfa` is on.

Because the lab farm asserts no MFA, `[auth].oidc_require_mfa_claim` is off. So a federated session
owes the engine's own second factor.

## Verify on your box

These AD FS details have not been read on the farm, and step 2 and cell L6a test them:

- the cmdlet parameters `Add-AdfsServerApplication -GenerateClientSecret -Description` and
  `Add-AdfsWebApiApplication -IssuanceTransformRules -AccessControlPolicyName`;
- the claims the `allatclaims` scope carries into the id_token, the `upn` claim the engine reads as
  the username (`[auth].oidc_username_claim = 'upn'`), and whether `amr` arrives;
- whether AD FS accepts the `max_age` the engine sends.

psmith is smartcard-required, and the lab holds no smartcard. psmith may therefore never get past
AD FS. L9 records what happens.
