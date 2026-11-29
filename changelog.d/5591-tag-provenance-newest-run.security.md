- **The release tag gate no longer lets a re-run of an older workflow run, or a job that has not
  started yet, clear a required check.** Re-running an older run of a workflow added newer check
  runs to that older run, so its green would have hidden a newer run's red on the same workflow and
  trigger; the newest run's result is now judged as well. A job gated by `needs:` has no check run
  until it starts, so while main's push run was still going, the merge-queue run's green would have
  released the tag on its own; the gate now waits for a running workflow run that has not yet
  reported a required check its workflow reported elsewhere on the commit, and refuses once the
  newest run of a workflow and trigger finishes without a check an older run of it reported.
  (`BACKLOG #5591`)
