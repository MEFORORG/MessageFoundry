- **An engine stop step that raises an error or is cancelled no longer skips the steps after
  it.** Before, an error in a runner's stop ahead of the message graph's stop ended the engine's
  stop there, so every step after it was skipped, at least the later runners' stops, the graph's
  own stop, the intake monitor's stop, the drains and the store's close. Now an ordinary error or
  a cancel in any step but the graph's own stop is held, the later steps run, and the store still
  closes. The first error is raised at the end, unless another is raised in its place, such as a
  cancel, a SystemExit, a KeyboardInterrupt or the graph's own error. Each such error is logged,
  with its step's name and traceback, before the next step starts, so a service killed while a
  later step is still running has already written it to its local log; a forwarded copy still
  queued for an off-box collector can be lost. A SystemExit or KeyboardInterrupt is not held:
  ahead of the graph's stop it ends the stop with the store open, and after it, it skips the
  steps left but not the store's close. When the graph's own stop fails or is cancelled, the
  engine's stop also ends there with the store open, since the graph may still be serving.
  (`BACKLOG #8190`)
