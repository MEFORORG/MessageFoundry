- **A reference snapshot write reserves its invocations ahead, encrypts off the loop, and takes a
  per-set lock.** On every backend, writing a reference snapshot now reserves its AES-GCM
  invocations ahead in the persisted per-key bound before the first encrypt (ASVS 11.3.4), unless
  the reserve already covers it. It also runs the JSON encoding, the at-rest encrypts (batched
  under Transit) and the read cache's seal off the event loop. On Postgres and SQL Server the
  write's transaction takes a lock per reference set before its DELETE. A second process writing
  the same set waits for that lock, then replaces the first writer's rows. Only if it waits longer
  than `command_timeout` does its write fail, rather than leave the first writer's rows behind. Postgres inserts the rows in batches. The reference purge
  does not take that lock. The Postgres and SQL Server changes were tested against offline fakes,
  not a live server.
- **An attachment put can no longer deadlock the SQLite store's writers.** `put_attachment`
  reserved its invocations with the bound's pass lock held and then waited on the store's writer
  lock, the reverse of the order a checkpoint takes them in. With a third writer holding the writer
  lock while both queued, the two could wedge each other and every later writer. The attachment
  put and the reference snapshot write now take the writer lock first, as the checkpoint, the
  at-open seal and the rotation batch already did. On every backend, a store close also waits for
  a reference snapshot's or an attachment put's off-loop encrypt burst still running before it
  settles the invocation bound, so it cannot refund reserve that burst then spends. A cancelled
  snapshot write now returns without waiting for its burst; the close still waits for it.
