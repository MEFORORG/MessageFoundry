- **A `DatabaseRef` statement past its wall-clock bound is cancelled, and its connection
  discarded.** At the bound the engine now issues `SQLCancel` on the statement, through the
  connection's call gate, and closes the connection once the abandoned call returns rather than
  returning it to the pool. A set holds at most one abandoned call: while it runs, a sync of that
  set fails as `ReferenceStatementStillRunning` before anything is dialled, and the last-good
  snapshot keeps serving. Before, each pass could abandon another call against a source that never
  returned, one held connection, server session and worker thread per pass (docs/CONNECTIONS.md,
  *The statement timeout*).
