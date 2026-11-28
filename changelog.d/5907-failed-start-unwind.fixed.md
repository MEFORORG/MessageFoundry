- **A failed start no longer waits with no bound on a hung alert host when the store's open is
  what failed.** Before, a store open that raised, or was cancelled, drained the alert notifier
  with no deadline, so a blackholed webhook or SMTP host held the failed start, and the process,
  open. That drain now runs under the startup unwind's bounds, and a cancel still propagates once
  it has run. The unwind's ERROR counting the alerts not confirmed delivered is now logged once
  every unwind step has run, so a loop stall that lets the teardown cut the notifier's close
  before its own wait ends no longer loses it. A seal page disarm that raises at shutdown is
  logged and no longer skips the steps that stop the engine and close the store. (`BACKLOG #5907`)
