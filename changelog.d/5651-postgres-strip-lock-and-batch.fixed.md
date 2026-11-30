- The PostgreSQL embedded-document strip locks each run of a batch's message rows in
  `(received_at, id)` order before it writes them back, under READ COMMITTED, so its in-flight
  check runs after the locks are held. A replay that holds a message row when the write reaches it
  now wins once it commits; before, the strip's UPDATE waited for the row, re-checked only that
  row, and stripped the body the replay had just re-queued. Its write-back takes only the rows that
  lock returned, so it never writes a row the lock skipped. With a non-zero
  `[store].command_timeout`, each lock acquisition it waits on is bounded by it (PostgreSQL's
  `lock_timeout`), as each row's UPDATE statement was before, so waits that are each under it but
  add up past it do not roll the batch back (BACKLOG #5651).
- That write-back is now a few guarded UPDATEs per batch, split by the size of the stored and new
  cells, rather than one per row. Its compare-and-swap compares the SHA-256 of the stored cell
  (BACKLOG #5651).
- The PostgreSQL strip scan applies each connection's own cutoff in SQL, so it no longer fetches the
  bodies of keep-forever connections, or of connections not yet due, only to skip them
  (BACKLOG #5651).
