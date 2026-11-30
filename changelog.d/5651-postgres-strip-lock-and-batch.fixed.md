- The PostgreSQL embedded-document strip locks each row of a run of a batch's message rows, one
  statement per row, in `(received_at, id)` order before it writes the run back, under READ
  COMMITTED, so its in-flight check runs after the locks are held. A replay that holds a message
  row when the write reaches it now wins once it commits; before, the strip's UPDATE waited for the row, re-checked only that
  row, and stripped the body the replay had just re-queued. Its write-back takes only the rows that
  lock returned, so it never writes a row the lock skipped. Each row's lock is its own statement,
  as each row's UPDATE was before, so each row's wait has its own `[store].command_timeout` (and
  any server `statement_timeout`) (BACKLOG #5651).
- That write-back's UPDATEs are now a few guarded UPDATEs per batch, split by the size of the
  stored and new cells, rather than one per row; each row still takes its own lock statement. Its
  compare-and-swap compares the SHA-256 of the stored cell (BACKLOG #5651).
- The PostgreSQL strip scan applies each connection's own cutoff in SQL, so it no longer fetches the
  bodies of keep-forever connections, or of connections not yet due, only to skip them
  (BACKLOG #5651).
