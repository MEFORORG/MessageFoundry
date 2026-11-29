- **A `DatabaseRef` statement is bounded on the wall clock as well as per call.** Its
  `statement_timeout` now also bounds the statement as a whole, from the cursor to its close, at
  the value plus 1 s, as well as each statement call as the ODBC query timeout. Before, a result
  that arrived one fetch call at a time, each call inside the bound, or a call the driver did not
  cut, would hold that statement, and with it the sequential sync pass, without bound. This
  bounds the `DatabaseRef` statement only, not the rest of the pass; at least
  `statement_timeout = 0`, the login role probe, and a pool close that still waits for an
  abandoned call are outside it (docs/CONNECTIONS.md, *The statement timeout*). A statement still
  running at the bound fails that sync as `ReferenceStatementTimedOut` and the last-good snapshot
  keeps serving; one that had already fetched its rows, or failed, before an overrun in its
  cursor close keeps that outcome. A large set whose whole statement takes longer than the value,
  though each call is quick, now fails where it synced before; raise `statement_timeout` on it.
- **A cursor refused with `HYC00` or `HY092` is read as the driver refusing `statement_timeout`
  only where a timeout reached it.** That is, where the pool set a non-zero value and the
  connection's driver handle holds a query timeout. One shared classifier reads it, so the
  `DatabaseRef` sync and every DATABASE connection path that classifies a refused cursor agree.
