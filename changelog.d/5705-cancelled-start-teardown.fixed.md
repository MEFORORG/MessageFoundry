- **A wiring start cancelled part way through now tears down what it had started.** Before, only
  an ordinary startup error unwound a partial start, so a cancel during startup left at least its
  built connectors, bound listeners and background tasks behind with the runner not marked
  running. The cancel now runs the same teardown, within a short bound, and still propagates. A
  teardown that a hung source stop holds past the bound is cut, and what it left stays for a later
  stop to finish. (`BACKLOG #5705`)
