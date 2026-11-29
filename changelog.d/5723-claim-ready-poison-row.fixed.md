- **One poison row in an unordered claim no longer withholds the rows claimed with it.** When a
  row's payload did not open and its dead-letter write then raised, `claim_ready` raised too,
  on SQLite, PostgreSQL and SQL Server. It threw away the rows it had already opened and left
  the whole batch `inflight` until the next start, so a lane with many such rows delivered
  nothing past them. The claim now settles that row on its own and returns the rest. A row whose
  own cell was refused, and whose dead-letter handling then raised an error of a type in
  `PROGRAMMING_ERRORS`, is dead-lettered through the retry path with no retry, so it does not
  come back first in a later claim, unless that fallback write fails too or, on PostgreSQL and
  SQL Server, the epoch fence declines it, which leaves the row to the new leader. Its message
  goes to `ERROR` once its other rows resolve. The fallback shares code with
  the dead-letter write, so a bug in that shared code leaves the row in place. Any other row
  whose open or settling raised an error of a `PROGRAMMING_ERRORS` type or a `CipherError` is
  left as the claim's writes left it and is not dead-lettered here, at least an engine error in
  the open itself on PostgreSQL and SQL Server and any such error after a key service gave no
  verdict; one still `inflight` stays so until recovery re-pends it: at start on a single-node
  engine, when a node becomes leader on clustered SQL Server, or at least by lease expiry on
  clustered PostgreSQL. An error of any other type, a database error for example, still
  propagates out of the claim as before.
  Each case writes an ERROR line with the row id, the error's type and where it was raised. The
  claim still raises the first such error when none of its rows opened; when healthy rows come
  back with it, the ERROR line is the only signal. That includes an error the alert step of the
  claim's own tag-failure report raises: the report lets it propagate, as before, and the claim
  then settles that row alone when that error is of a `PROGRAMMING_ERRORS` type or a
  `CipherError`, and otherwise raises it, as before. When the fallback reports the row's tag failure,
  an error its alert step raises is contained there: one of a `PROGRAMMING_ERRORS` type is named
  by its built-in type on an ERROR line, and any other is logged by its type and swallowed.
  Every other caller of the tag-failure report still lets an alert-step error propagate out of
  it, the other claims included. (`BACKLOG #5723`)
