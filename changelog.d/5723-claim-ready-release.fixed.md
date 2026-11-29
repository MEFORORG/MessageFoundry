- The unordered queue claim (`claim_ready`) on SQLite and PostgreSQL no longer leaves the rest of a
  claimed batch `inflight` when setting a row aside fails, or when opening a row raises an engine
  error: the claimed rows still `inflight` are set aside with a short backoff before the error
  propagates. If that write fails too, the rows stay `inflight` until the next start (SQLite) or
  until their lease or startup recovery re-pends them (PostgreSQL). The claim now returns its items
  in `next_attempt_at` order, and on SQLite a negative claim limit is refused instead of claiming
  every due row (BACKLOG #5723).
- The parity body read (`outbox_payloads_for`) on SQLite and PostgreSQL opens a dead row's payload
  before its `last_error` cell, as SQL Server does, so a dead row whose payload fails its queue tag
  is left out without its `last_error` being decrypted. On SQL Server that read now commits, or on
  an error rolls back, the read transaction it opens before the connection goes back to the pool
  (BACKLOG #5736).
