- **A `DatabaseRef` statement past its wall-clock bound is cancelled, and its connection
  discarded.** At the bound the engine now issues `SQLCancel` on the statement, through the
  connection's call gate, and closes the connection once the abandoned call returns, with no
  rollback to ready it for reuse. A call abandoned at the bound, the statement or its cursor
  close, counts against a cap of one per set and login: while it runs, a sync of that set fails
  as `ReferenceStatementStillRunning` before anything is dialled, and the last-good snapshot keeps
  serving. Before, each pass could dial again beside a call abandoned against a source that never
  returned, one more held connection, server session and worker thread per pass
  (docs/CONNECTIONS.md, *The statement timeout*).
