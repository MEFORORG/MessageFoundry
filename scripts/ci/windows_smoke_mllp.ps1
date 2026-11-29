# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
  The windows-service-smoke leg's MLLP check: send one synthetic ADT to the installed service and
  require that it reaches PROCESSED (BACKLOG #5473).

.DESCRIPTION
  Run from the checkout root by ci.yml's "Send an MLLP message and confirm it was recorded" step,
  after the service answered /health. It lives here, not in ci.yml, because ci.yml sits near
  GitHub's 512,000-byte workflow file limit. tests/test_ci_windows_smoke_mllp_read.py runs this
  file's text under pwsh as a script block, with a stand-in for `python`, against each case it must
  refuse.

  RUN ONLY ON A HOSTED RUNNER: it sends an ADT to whatever listens on 127.0.0.1:2575, and that
  engine may route it on. It refuses to start anywhere but a GitHub-hosted runner.

  It fails on at least:
  - a non-zero exit from samples\send_mllp.py (a refused connection, a refused file, a reply over
    the frame cap);
  - an ACK without MSA|AA, because send_mllp.py exits 0 on a NAK;
  - an IB_Test_ADT message that has not reached PROCESSED within 30 seconds, on every account leg.
    ROUTED is not enough: it cannot tell a pending transform from a pending delivery. The install
    step gives the archive outbound an absolute folder the service account can write, through the
    sample's `adt_archive_dir` value, because the service's working folder is the install root,
    where the virtual and local-user accounts get read and execute only.

  $PSNativeCommandUseErrorActionPreference is set off here, so a native non-zero exit reads the
  same on any pwsh: rigadmin's exit 1 with a count means "not reached", and the step prints the
  listener's messages before it fails, so the real disposition is in the log.

  The read is signed in as the rig Administrator (vault BACKLOG #2719): MEFOR_RIG_ADMIN_PASSWORD
  comes from the step's environment. The API read pins the certificate the engine minted.
#>
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { & { $ErrorActionPreference = 'Stop'; throw "STOP     this must run on a GitHub-hosted runner, but this is $([Environment]::MachineName); nothing ran" } }
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$cert = "C:\ProgramData\MessageFoundry\api-generated-cert.pem"
$ack = @(& python samples\send_mllp.py samples\messages\adt_a01.hl7)
$sent = $LASTEXITCODE
$ack
if ($sent -ne 0) { throw "send_mllp.py exited $sent" }
if (-not @($ack | Where-Object { $_ -match '^MSA\|AA\|' })) { throw "no MSA|AA in the ACK" }
$base = "/messages?channel_id=IB_Test_ADT"
$count = & python -m harness.load.rigadmin get --engine https://127.0.0.1:8765 --cacert $cert --field total --at-least 1 --timeout 30 "$base&status=processed"
$rc = $LASTEXITCODE
if ($rc -ne 0) {
  if ($rc -ne 1 -or "$count" -notmatch '^\d+$') { throw "rigadmin exited $rc with no count (4: could not sign in)" }
  & python -m harness.load.rigadmin get --engine https://127.0.0.1:8765 --cacert $cert $base
  throw "no IB_Test_ADT message reached PROCESSED within 30 s"
}
"IB_Test_ADT messages processed = $count"
