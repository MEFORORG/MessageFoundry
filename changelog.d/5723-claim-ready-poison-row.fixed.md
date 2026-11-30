- **One poison row in an unordered claim no longer withholds the rows claimed with it.** When a
  row's payload did not open and an engine error (a type in `PROGRAMMING_ERRORS`, such as a
  `TypeError`) escaped its handling, from its dead-letter write for example, `claim_ready` raised,
  on SQLite, PostgreSQL and SQL Server. It threw away the rows it had already opened, and left the
  rows it had not settled `inflight` until recovery. An error of a `PROGRAMMING_ERRORS` type or a
  `CipherError` that escapes one row's open, or the handling of its failed open, is now contained
  to that row, and the claim returns the rows that opened. An ERROR line names the row id, the
  error's type and where it was raised, and the claim still raises the first such error when none
  of its rows opened. An error of any other type that escapes, a database error for example, still
  propagates out of the claim as before, and need not write that line.
  When the error is an engine error that the dead-letter write itself raised, for a row whose open
  raised a `CipherError`, except one where a key service gave no verdict, the claim tries to
  dead-letter the row through the retry path with no retry.
  The row's refusal is reported first: a tag failure with its audit row and alert, as before, and
  any other refusal with a new audit row, `store.queue_payload_unopenable`, and no new alert. That
  row holds the channel, the row's stage and a short prefix of its id. The second write is tried only
  when the report's audit write returned and its alert step raised nothing. That does not prove
  that an alert was delivered: at least the alert hook and its forwarder swallow errors. A tag
  failure's alert made between the two writes says that whether the first one landed is unknown,
  and the log line after the second write gives its result. The second write shares code with the
  first, so a bug there fails both, and on PostgreSQL and SQL Server the epoch fence can decline it. The row is then left as those writes
  left it. Each later claim that refuses a row left like this can report it again, with no limit.
  A written row's message goes to `ERROR` once its other rows resolve.
  After an error is contained, each later row of that claim is reported the same way before its
  first dead-letter write, so a tag failure's alert does not say whether the row was written. The
  log line after that write says that, or that it is unknown, unless that log step itself raises.
  If the report's audit write raises, or an error escapes its alert step, the row is not written:
  it stays `inflight` until recovery, and a later claim that refuses it can report it again. On
  SQLite, after a contained error, a later row whose open raised anything but a `CipherError`, a
  `sqlite3.OperationalError` or an `OSError` is also left `inflight`, and an ERROR line names it.
  A later row whose open raised a `CipherError`, except one where a key service gave no verdict,
  can be dead-lettered once it is reported. Before, it stayed `inflight`, so one refused only once
  was delivered after recovery. An operator can replay such a row. The new audit row is written
  only before these two dead-letter writes: the second write of a row, and the first write of a
  row after an error is contained. As before, no other dead-letter write adds an audit row for a
  refusal that is not a tag failure.
  Any other row an error is contained to is left as the claim's writes left it, with no second
  write and no further report. At least these are: an engine error in the open itself on
  PostgreSQL and SQL Server, and an error in the key-service check, the logging, the report or the
  set-aside. On every claim, an error in the log line that follows a dead-letter write no longer
  skips the tag-failure report. If an audit write or alert in the claim's own report fails, it is
  not tried again in that claim, as before. A row still `inflight` is re-pended by at least
  recovery at start on a single-node engine, or when a node becomes leader on clustered SQL
  Server, or lease expiry on clustered PostgreSQL.
  When the report before the second write runs, an error its alert step raises is contained: one
  of a `PROGRAMMING_ERRORS` type is named by its built-in type on an ERROR line, any other is
  logged by its type and swallowed, and either way the second write is not tried. An error from a
  report made after a failed log line is logged by its type, so the log line's error is the one
  raised. Every other tag-failure report still lets an alert-step error propagate out of it;
  `claim_ready` then contains that error to its row only if it is of a type named above.
  (`BACKLOG #5723`)
