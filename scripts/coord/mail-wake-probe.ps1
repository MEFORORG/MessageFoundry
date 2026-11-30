# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
<#
.SYNOPSIS
    Measure whether the revived urgent mail tier wakes an IDLE session: send one tokened note after a delay.

.DESCRIPTION
    The owner ruled on 2026-11-29 to revive scripts/hooks/mail-watch.ps1, measuring first (ADR 0161,
    BACKLOG #1215). This procedure passed on 2026-11-29, and ADR 0161 records the result; the
    installer's rows are still opt-in until a separate change makes them defaults. The mechanism, a rewake
    on exit code 2, was verified on 2026-08-05 for a watcher armed at SessionStart. What has never been
    shown is the case the tier exists for: a session sitting idle at a prompt, nobody typing, woken by
    mail on its own. This script supplies the mail; a person watches the session.

    It waits -DelaySeconds, sends ONE note through mail.ps1 to -To, and prints a unique token and the
    send time. The note's body carries both, so the woken session's own output shows which send it saw.

    THE PROCEDURE. Use one config root, and leave every other root as it is.
      0. Run it only once this script's branch is on main AND the primary checkout has pulled it. The
         installed wake shim runs the PRIMARY checkout's mail-watch.ps1 and mail-drain.ps1 first
         (install-coordination.ps1, New-WakeShimCommand), so a run before that measures older code.
      1. Install the tier on that root only:
           pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Script mail-watch -SettingsPath <root>\settings.json
         and confirm with the same command plus -Status: the mail-watch OPT-IN rows on UserPromptSubmit
         and on Stop both read "OPT-IN, INSTALLED".
      2. Start a NEW session under that root, in the worktree that will receive the mail. A running
         session keeps the hooks it booted with.
      3. Send it one short prompt, let the turn finish, then stay idle. CHECK THE PROMPT AND THE TURN'S
         END WERE NOT HELD: the session must answer at once and return to the prompt. A prompt that
         hangs, or is erased, or a turn that does not end, means a hook ran synchronously, where its
         exit 2 blocks; record that as a FAIL and uninstall (step 8). The idle window opens at the end
         of each turn: the watcher armed at that Stop polls from it for the -MaxWaitSeconds the
         installed command passes, which the installer sets a margin under the row's timeout
         (install-coordination.ps1, New-WakeShimCommand), so step 5 must send inside that window,
         counted from the turn's end. A root installed before the installer passed a wait runs
         mail-watch.ps1's shorter default until step 1 runs there again.
      4. Leave the session idle. Type nothing into it.
      5. From another shell, run this script with -To set to that worktree's path:
           pwsh -NoProfile -File scripts\coord\mail-wake-probe.ps1 -To <worktree path> -ToSessionId <session id> -DelaySeconds 30
         -ToSessionId scopes the note to the measured session, so another session in that worktree
         whose hook payload carries a session id cannot show or consume it first. A reader whose
         payload has no session_id is not filtered (mail-drain.ps1 skips the address test without
         one), so it can still show or consume the note. No other mail should reach that box during
         the run: an arrival spends the one-shot watcher once a wake shows it. A broadcast sent with
         mail.ps1 -NoWake, as the announce hook's are, does not.
      6. Watch the idle session. PASS: it starts a turn on its own, before anyone types, and the
         injected wake carries the printed token: read it in the session's transcript, not only in
         the model's reply, which the mail's reply rule may keep to a line without the token. FAIL:
         nothing happens until someone types, or the token first appears only after a prompt. Record the result, and on a pass the wake latency, the
         time the session showed the token minus the printed queued time, in ADR 0161.
      7. On a PASS, test re-arming with a second probe: type nothing, wait for the woken turn to end,
         and run step 5 again. A woken turn submits no prompt, so only its own Stop can arm the next
         watcher. Record whether the second token also wakes the session on its own.
      8. To take the tier off that root again:
           pwsh -NoProfile -File scripts\coord\install-coordination.ps1 -Script mail-watch -Uninstall -SettingsPath <root>\settings.json

    A FAIL does not prove the mechanism broken: a send later than the watcher's wait (step 3) after the
    turn ended had no watcher left to wake it. Repeat with the send inside that window before recording
    a fail.

    This script only sends. It does not install, read the recipient's session, or decide the result.

.EXAMPLE
    pwsh -NoProfile -File scripts\coord\mail-wake-probe.ps1 -To D:\Code\MessageFoundry-probe -DelaySeconds 30
#>
[CmdletBinding()]
param(
    # The recipient worktree's directory, passed to mail.ps1 -To. Never "all" or a seat id: a broadcast
    # would send the note to every live seat, and an empty roster sends nothing yet exits 0.
    [Parameter(Mandatory)][string]$To,
    # How long to wait before sending, so the caller can step away from the idle session first.
    [ValidateRange(0, 3600)][int]$DelaySeconds = 30,
    # The measured session's id, passed to mail.ps1 -ToSessionId so no other session whose payload
    # carries a session id takes the note; a reader with no session_id is not filtered.
    [string]$ToSessionId,
    # Passed to mail.ps1 -MailRoot. Tests point it at a fixture queue; leave it unset for a real run.
    [string]$MailRoot
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $To -PathType Container)) {
    throw "mail-wake-probe: -To must be the recipient worktree's directory, and '$To' is not one. Nothing was sent."
}
# Passed on as an absolute path, so a relative value such as `all`, naming a folder here, can never
# reach mail.ps1 as its broadcast keyword.
$To = (Resolve-Path -LiteralPath $To).ProviderPath

if ($DelaySeconds -gt 0) {
    Write-Host "mail-wake-probe: waiting $DelaySeconds s before sending to $To"
    Start-Sleep -Seconds $DelaySeconds
}

$token = "wake-probe-$([guid]::NewGuid().ToString('N').Substring(0, 12))"
$sent = [DateTime]::UtcNow.ToString('o')
$body = "mail-wake-probe token=$token sent=$sent. This note measures whether an idle session wakes on its own (ADR 0161). Reply with the token and the time you saw it; take no other action."

$mailArgs = @('-NoProfile', '-NonInteractive', '-File', (Join-Path $PSScriptRoot 'mail.ps1'), '-Send', '-To', $To, '-Body', $body)
if ($ToSessionId) { $mailArgs += @('-ToSessionId', $ToSessionId) }
if ($MailRoot) { $mailArgs += @('-MailRoot', $MailRoot) }
# A child process, not a dot-source or call: mail.ps1 exits, and that exit would end this script too.
& pwsh @mailArgs
if ($LASTEXITCODE -ne 0) {
    throw "mail-wake-probe: mail.ps1 exited $LASTEXITCODE, so no probe was sent. Token $token is void."
}
# Stamped after mail.ps1 returns, so the note is in the inbox by then: measure latency from this one.
# sent= is earlier by mail.ps1's own start-up and root resolution, which is not the watcher's time.
$queued = [DateTime]::UtcNow.ToString('o')

Write-Output "token=$token"
Write-Output "sent=$sent"
Write-Output "queued=$queued"
