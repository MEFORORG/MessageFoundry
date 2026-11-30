- **An engine stop step that raises an error or is cancelled no longer skips the steps after
  it.** Before, an error in a runner's stop ahead of the message graph's stop ended the engine's
  stop there, so the intake monitor's stop, the drains and the store's close were skipped. Now an
  ordinary error or a cancel in any step but the graph's own stop is held, the later steps run,
  and the store still closes; the first error is raised at the end, unless a cancel, a
  SystemExit or a KeyboardInterrupt is raised in its place. Each such error is logged, with its
  step's name and traceback, before the next step starts, so a service killed while a later step
  is still running has already logged it. A SystemExit or KeyboardInterrupt is not held: ahead
  of the graph's stop it ends the stop with the store open, and after it, it skips the steps
  left but not the store's close. When the graph's own stop fails or is cancelled, the engine's
  stop also ends there with the store open, since the graph may still be serving.
  (`BACKLOG #8190`)
