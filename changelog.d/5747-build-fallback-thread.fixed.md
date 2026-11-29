- **A connector build the executor never began now runs off the event loop.** When the loop's
  default executor refuses a connector build or a reload's build check at submit, or cancels or
  fails it while queued, the build runs on a thread of its own rather than on the event loop, so
  at least a DATABASE connector's driver-file reads and `sslcapath` listing no longer block the
  loop on that path. Only when that thread's start raises, whether or not the thread began, does
  the build still run on the event loop, unless a thread that began has already taken it. Either
  fallback is logged at WARNING, naming where the build runs. (`BACKLOG #5747`)
