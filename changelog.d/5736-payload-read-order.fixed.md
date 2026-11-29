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
