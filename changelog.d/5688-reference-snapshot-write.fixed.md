- **A reference snapshot write reserves its invocations, encrypts off the loop, and leaves no
  orphan rows.** On every backend, writing a reference snapshot now reserves its AES-GCM
  invocations in the persisted per-key bound before the first encrypt (ASVS 11.3.4), and runs the
  JSON encoding, the at-rest encrypts and the read cache's seal off the event loop. On Postgres and
  SQL Server the write's transaction first takes a lock per reference set, so two processes writing
  one set at once no longer both delete before either commits and leave one version's rows behind
  the version that won. Postgres inserts the rows in one batch. The Postgres and SQL Server changes
  are tested against offline fakes, not a live server.
