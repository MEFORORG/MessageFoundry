- **A `DatabaseRef` statement past its wall-clock bound has its connection discarded, and is cancelled where a call is running.**
  Where the bound fires before the cursor close, the engine now closes the connection once the
  abandoned call returns, with no rollback to ready it for reuse, and issues `SQLCancel`, through
  the connection's call gate, only where an execute or fetch is running. In the `cursor()` call
  it issues no cancel, and in the cursor close it issues no cancel and does not discard. A
  sync that leaves a call of its statement running, whatever ended it, holds its set and login
  to at most one such call per engine process, except on at least the paths that docs/CONNECTIONS.md, *The
  statement timeout*, lists; a sync that cap refuses fails as `ReferenceStatementStillRunning`. Before,
  each pass could dial again beside a call abandoned against a source that never returned, one
  more held connection, server session and worker thread per pass.
