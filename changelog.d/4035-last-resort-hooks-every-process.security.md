- **The last-resort exception hooks now reach more of the shipped processes, and cover exceptions
  Python could not raise.** At least the sandbox worker child, the supervisor's config-preflight
  child and the tray never ran through the command-line shell that installs `sys.excepthook` and
  `threading.excepthook`, so an uncaught exception there would have printed a raw traceback, which
  can quote a field value. Those three now install the same hooks. Each of them, and every
  command line, also replaces the stdlib `sys.unraisablehook` with one that writes the exception
  to stderr as one line: its text as `safe_exc` redacts it, then through the credential-value
  pass `scrub_credentials`, with control characters escaped. That is not every pass a log handler
  applies: at least the query-parameter pass and the binary-carriage pass do not run on it, and a
  private-key block's body is not masked, because `safe_exc` rewrites the block's markers first.
  That hook takes an exception from at least a
  `__del__`, a collected generator's `finally`, such as a refused `accepts=` verdict's, or an
  `atexit` callback. It names the place by the functions, file names and lines involved, never by
  an object's `repr`. It writes to stderr, where the stdlib default wrote, rather than through
  `logging`, so a configured log handler or the log forwarder does not see the line. A hook
  another host put in, such as a test runner's, is left in place, and the remote-debug guard's
  wrapper stays in front of the new hook. The config-preflight child's summary line now carries a
  prefix the supervisor selects it by, since a hook line can follow it. A `MemoryError`,
  `SystemExit` or `KeyboardInterrupt` that reaches the unraisable hook is reported and ignored, as
  before; it does not recycle a sandbox worker. (`BACKLOG #4035`)
