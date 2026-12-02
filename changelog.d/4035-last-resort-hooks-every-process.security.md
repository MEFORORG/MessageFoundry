- **The last-resort exception hooks now reach more of the shipped processes, and cover exceptions
  Python could not raise.** At least the sandbox worker child, the supervisor's config-preflight
  child and the tray never ran through the command-line shell that installs `sys.excepthook` and
  `threading.excepthook`, so an uncaught exception there would have printed a raw traceback, which
  can quote a field value. They now install the same hooks. Each of these processes, and every
  command line, also replaces the stdlib `sys.unraisablehook` with one that writes the exception
  to stderr through the same redaction, as one line. That hook takes an exception from a `__del__`
  or from a collected generator's `finally`, such as a refused `accepts=` verdict's. It names the
  place by the functions, file names and lines involved, never by an object's `repr`. It writes to
  stderr, where the stdlib default wrote, rather than through `logging`, so a configured log
  handler or the log forwarder does not see the line. A hook another host put in, such as a test
  runner's, is left in place, and the remote-debug guard's wrapper stays in front of the new hook.
  A `MemoryError`, `SystemExit` or `KeyboardInterrupt` that reaches the unraisable hook is reported
  and ignored, as before; it does not recycle a sandbox worker. (`BACKLOG #4035`)
