- **The release tag gate no longer lets a re-run of an older workflow run, or a job that has not
  started yet, clear a required check.** Re-running an older run of a workflow added newer check
  runs to that older run, so its green would have hidden a newer run's red on the same workflow and
  trigger; the newest run's result is now judged as well. A job gated by `needs:` has no check run
  until it starts, so while main's push run, or a re-run attempt of it, was still going, an earlier
  green would have released the tag on its own. The gate now waits while the newest run of each
  workflow and trigger is going, for every required check that workflow ran on the commit, and
  refuses once that newest run finishes without a check an older run of it reported. A workflow
  that never ran a required check on the commit is not waited for. (`BACKLOG #5591`)
