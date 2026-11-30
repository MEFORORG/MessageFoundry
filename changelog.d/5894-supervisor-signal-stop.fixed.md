- **`messagefoundry supervise`: a shutdown signal now asks the supervisor to stop.** One that
  lands before the supervisor's run task has taken its first step also cancels that unstarted
  task. On Windows a second Ctrl-C during the shutdown drain no longer cuts the drain
  short, so the engine-shard children are still stopped, and a Ctrl-C during the CRL reload's stop
  cuts that stop rather than cancelling the process's main task. While the supervisor's handlers
  are installed, every signal is logged, a repeated one during the drain with how long the stop has
  run, and no number of them ends the process sooner. A cancellation of `supervise` from outside is
  raised once the drain ends, rather than returned as exit 0; a failed drain still returns 3, and a
  watcher failure is raised instead. Once `asyncio.run`'s own SIGINT handler has taken a Ctrl-C,
  at least with `install_signal_handlers` false on the main thread, a cancellation that reaches
  the supervisor while it runs is read as that Ctrl-C, and ends in an exit code, not
  `KeyboardInterrupt`, as before. The closing wait for the loop's worker threads is bounded at
  10 seconds rather than `asyncio.run`'s 300. Signals outside the handlers' span are still
  mishandled: at least on Windows a Ctrl-C during discovery, or during the teardown after
  `supervise` returns, goes to `asyncio.run`'s own handler and can lose the exit code. The
  interpreter's own exit still waits, with no timeout, for a worker thread that never returns, and
  a `SystemExit` or `KeyboardInterrupt` raised inside a task can still lose exit 3; ADR 0037 says
  how. (`BACKLOG #5894`)
