- **One poison row in an unordered claim no longer withholds the rows claimed with it.** When a
  row's payload did not open and its dead-letter write then raised, `claim_ready` raised too,
  on SQLite, PostgreSQL and SQL Server. It threw away the rows it had already opened and left
  the whole batch `inflight` until the next start, so a lane with many such rows delivered
  nothing past them. The claim now settles that row on its own and returns the rest. A row whose
  own cell was refused, and whose dead-letter handling then hit an error in the engine's own
  code, is dead-lettered through the retry path with no retry, so it does not come back first
  in a later claim, unless that fallback write fails too or, on PostgreSQL and SQL Server, the
  epoch fence declines it, which leaves the row to the new leader. Its message goes to `ERROR`
  once its other rows resolve. A tag failure on such a row is reported with an audit row and an
  alert, also when the fallback write fails. It is not reported again when the fallback finds the
  row already resolved or gone, and it is not reported here when the epoch fence declines the
  fallback. A tag-failure report whose audit write or alert fails logs an ERROR line naming the
  error's type and goes on, keeping an audit row it already wrote. The fallback shares code with
  the dead-letter write, so a bug in that shared code leaves the row in place. Any other row
  whose open or settling raised is left as it stands and is not dead-lettered here, at least an
  engine error in the open itself on PostgreSQL and SQL Server and any error after a key service
  gave no verdict, until the next start or, on PostgreSQL, its lease expiry re-pends it.
  Each case writes an ERROR line with the row id, the error's type and where it was raised. The
  claim still raises the first such error when none of its rows opened; when healthy rows come
  back with it, the ERROR line is the only signal. (`BACKLOG #5723`)
