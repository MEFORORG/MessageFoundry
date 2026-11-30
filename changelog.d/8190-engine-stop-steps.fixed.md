- **An error or cancel in a held engine stop step no longer skips the steps after
  it. The message graph's own stop is not held.** Before, an error in a runner's stop ahead of the message graph's stop ended the engine's
  stop there, so every step after it was skipped, at least the later runners' stops, the graph's
  own stop, the intake monitor's stop, the drains and the store's close. Now the stop holds an ordinary error or
  a cancel from a held step, runs the later steps and still closes the store. The graph's own stop is not held.
  An error in the graph-stopped callback is logged only as a warning with its type. The first error is raised at the end, unless another is raised in its place, such as a
  cancel, a SystemExit, a KeyboardInterrupt or the graph's own error. Each ordinary error that a held step raises is logged,
  with its step's name and traceback, before the next step starts, so a service killed while a
  later step is still running has already written it to its local log; a forwarded copy still
  queued for an off-box collector can be lost. A SystemExit or KeyboardInterrupt is not held:
  ahead of the graph's stop it ends the stop with the store open, and after it, it skips the
  steps left but not the store's close. When the graph's own stop fails or is cancelled, the
  engine's stop also ends there with the store open, since the graph may still be serving.
  (`BACKLOG #8190`)
