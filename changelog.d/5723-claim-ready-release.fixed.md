- The unordered queue claim (`claim_ready`) on SQLite, PostgreSQL and SQL Server no longer leaves
  the rest of a claimed batch `inflight` when its per-row handling raises: at least a failed
  dead-letter or set-aside write, and on PostgreSQL and SQL Server an error from opening a row that
  is not a `CipherError`. The claimed rows still `inflight` (on PostgreSQL, only those this node
  owns) are set aside with a short backoff before the error propagates. A cancellation is not
  caught; it, or a failure of that write, leaves the rows `inflight` until the next start, or on
  PostgreSQL in clustered mode, where the start-time reset is skipped, until the leader's
  expired-lease reclaim re-pends them. A negative claim limit is refused
  with `ValueError` on all three; SQLite used to claim every due row. On SQLite and PostgreSQL the
  claim returns its items in `next_attempt_at` order (BACKLOG #5723).
- The parity body read (`outbox_payloads_for`) on SQLite and PostgreSQL opens a dead row's payload
  before its `last_error` cell, as SQL Server does, so a dead row whose payload fails its queue tag
  is left out without its `last_error` being decrypted. On SQL Server that read now commits, or on
  an error rolls back, the read transaction it opens before the connection goes back to the pool
  (BACKLOG #5736).
- The message list and content search on all three backends now audit the tag failures they
  collected when a later row's cell fails the read with an error. Unlike the dead-letter list,
  which audits them on a cancellation too, a cancelled list or search does not (BACKLOG #5694).
- When a live row's `last_error` fails to open in `outbox_payloads_for`, on all three backends,
  the bodies the read already opened are dropped before the error propagates, so its traceback
  holds none of them (BACKLOG #5736).
