- **The last-resort exception hooks now reach every shipped process, and cover exceptions Python
  could not raise.** The sandbox worker child, the supervisor's config-preflight child and the tray
  never ran through the command-line shell that installs `sys.excepthook` and
  `threading.excepthook`, so an uncaught exception there would have printed a raw traceback, which
  can quote a field value. They now install the same hooks. Every one of these processes, and every
  command line, also replaces the stdlib `sys.unraisablehook` with one that logs the exception
  through the same redaction. That hook takes an exception from a `__del__` or from a collected
  generator's `finally`, such as a refused `accepts=` verdict's. It names only the type of the
  object involved, never its `repr`. A hook another host put in, such as a test runner's, is left in
  place, and the remote-debug guard's wrapper stays in front of the new hook. A `MemoryError`,
  `SystemExit` or `KeyboardInterrupt` that reaches the unraisable hook is logged and ignored, as
  before; it does not recycle a sandbox worker. (`BACKLOG #4035`)
