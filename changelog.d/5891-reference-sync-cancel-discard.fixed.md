- **A `DatabaseRef` statement past its wall-clock bound is cancelled, and its connection
  discarded.** At the bound the engine now issues `SQLCancel` on the statement, through the
  connection's call gate, and closes the connection once the abandoned call returns, with no
  rollback to ready it for reuse. A sync that leaves a call of its statement running, whatever
  ended it, holds its set and login to at most one such call, except as docs/CONNECTIONS.md,
  *The statement timeout*, lists; a sync that cap refuses fails as
  `ReferenceStatementStillRunning`. Before, each pass could dial again beside a call abandoned
  against a source that never returned, one more held connection, server session and worker
  thread per pass.
