- **A reference snapshot write reserves its invocations ahead, encrypts off the loop, and takes a
  per-set lock.** On every backend, writing a reference snapshot now reserves its AES-GCM
  invocations ahead in the persisted per-key bound before the first encrypt (ASVS 11.3.4), unless
  the reserve already covers it. It also runs the JSON encoding, the at-rest encrypts (batched
  under Transit) and the read cache's seal off the event loop. On Postgres and SQL Server the
  write's transaction takes a lock per reference set before its DELETE. A second process writing
  the same set waits for that lock up to `command_timeout`, and its write fails rather than
  leaving the first writer's rows behind. Postgres inserts the rows in batches. The reference purge
  does not take that lock. The Postgres and SQL Server changes were tested against offline fakes,
  not a live server.
