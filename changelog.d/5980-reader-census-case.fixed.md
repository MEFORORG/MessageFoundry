- **A rename's check for other modules reading a rewritten binding now finds them by the loader's
  own file rule.** It matched `.py` with case on every platform, so on Windows it skipped a module
  such as `Feed.PY`, which the loader runs there, and a rename could miss a reader of the binding
  it rewrote. (`BACKLOG #5980`)
