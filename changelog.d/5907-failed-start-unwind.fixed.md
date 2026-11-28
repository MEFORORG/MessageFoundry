- **A failed start no longer waits on a hung alert host past the startup unwind's bounds when the
  store's open is what failed.** Before, a store open that raised, or was cancelled, drained the
  alert notifier with no bound of its own. A blackholed webhook or SMTP host then held the failed
  start, and the process, open for as long as its sends took to end. That drain now runs under the
  startup unwind's bounds, and a cancel still propagates once those bounded steps have run. The
  unwind's ERROR counting the alerts not confirmed delivered is now logged after the unwind's steps
  return, so a loop stall that lets the teardown cut the notifier's close before its own wait ends
  no longer loses it. As hardening, where a notifier's count of cut sends cannot be read, which
  no shipped notifier's read can fail, that ERROR names a cut's sends as an unknown number rather
  than as zero, and is logged for the cut even when no alert is counted. Also as hardening, a seal page disarm that raised
  an `Exception` at shutdown would now be logged rather than skip the steps that stop the engine
  and close the store. (`BACKLOG #5907`)
