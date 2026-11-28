- **A wiring start cancelled part way through now tears down what it had started, within a
  bound.** Before, only an ordinary startup error unwound a partial start, so a cancel during
  startup left at least its built outbound connectors, bound inbound connections and background
  tasks behind with the runner not marked running. The cancel now runs the same teardown and
  still propagates. A teardown that runs past the bound is cut, and what it left stays for a
  later stop. A teardown that ignores the cut keeps running in the background; until it ends, a
  later start of that runner is refused rather than built under it, and a later stop can overlap
  it. (`BACKLOG #5705`)
