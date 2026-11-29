- **One poison row in an unordered claim no longer withholds the rows claimed with it.** When a
  row's payload did not open and its dead-letter write then raised, `claim_ready` raised too,
  on SQLite, PostgreSQL and SQL Server. It threw away the rows it had already opened and left
  the whole batch `inflight` until the next start, so a lane with many such rows delivered
  nothing past them. The claim now settles that row on its own and returns the rest. A row whose
  handling hit an error in the engine's own code is dead-lettered through the retry path with no
  retry, and its message is finalized to `ERROR`, so it never comes back first in a later claim.
  A row whose write failed for a store fault is left as it stands until the next start and is not
  dead-lettered. Each case writes an ERROR line with the row id and the error's type. The claim
  still raises the first such error when none of its rows opened; when healthy rows come back
  with it, the ERROR line is the only signal. (`BACKLOG #5723`)
