A `DatabaseRef` sync's `statement_timeout` now also bounds the statement as a whole, from the
cursor to its close, on the wall clock, one second past the value, as well as each statement call
as the ODBC query timeout. Before, a result that arrived one fetch call at a time, each call inside
the bound, or a call the driver did not cut, would hold the sequential sync pass, and every other
set's sync behind it, without bound. A statement still running at the bound fails that sync as
`ReferenceStatementTimedOut` and the last-good snapshot keeps serving; one that had already
fetched its rows, or failed, before an overrun in its cursor close keeps that outcome. At
`statement_timeout = 0` nothing bounds the statement, as before. A large set whose whole statement
takes longer than the value, though each call is quick, now fails where it synced before; raise
`statement_timeout` on it. A cursor refused with `HYC00` or `HY092` is now read as the driver
refusing `statement_timeout` only where the connection holds a non-zero query timeout.
