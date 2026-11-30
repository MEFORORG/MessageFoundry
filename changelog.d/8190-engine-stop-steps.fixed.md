- **An engine stop step that fails no longer skips the steps after it.** Before, an error in a
  runner's stop ahead of the message graph's stop ended the engine's stop there, so
  the intake monitor's stop, the drains and the store's close were skipped. Every step but the
  graph's own stop now runs whatever the steps before it did, and the store still closes. The
  first error is raised once the store has closed. Each error is logged, with its
  step's name and traceback, before the next step starts, so a service killed while a later step
  is still running has already logged it. When the graph's own stop fails or is cancelled, the
  engine's stop still ends there with the store open, since the graph may still be serving.
  (`BACKLOG #8190`)
