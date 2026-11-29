- The PostgreSQL embedded-document strip locks a batch's message rows in `(received_at, id)` order
  before it writes them back, so its in-flight check runs after the locks are held. A replay that
  holds a message row when the write reaches it now wins once it commits; before, the strip's
  UPDATE waited for the row, re-checked only that row, and stripped the body the replay had just
  re-queued (BACKLOG #5651).
- That write-back is now a few guarded UPDATEs per batch, split by the size of the new cells,
  rather than one per row. Its compare-and-swap compares the SHA-256 of the stored cell, so a
  statement no longer carries each body twice (BACKLOG #5651).
- The PostgreSQL strip scan no longer reads the bodies of connections set to keep forever, and
  stays on the `(received_at, id)` index when it names the connections to read (BACKLOG #5651).
