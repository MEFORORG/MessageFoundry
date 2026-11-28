A `DatabaseRef` sync's `statement_timeout` now also bounds the statement as a whole, from the
cursor to its close, on the wall clock, at the value plus 1 s, as well as each statement call as
the ODBC query timeout. Before, a result that arrived one fetch call at a time, each call inside
the bound, or a call the driver did not cut, would hold the sequential sync pass, and every other
set's sync behind it, without bound. The pass is now bounded except at least where
docs/CONNECTIONS.md, *The statement timeout*, says it is not: at `statement_timeout = 0`, in the
login role probe, and where a pool close still waits for an abandoned call. A statement still
running at the bound fails that sync as `ReferenceStatementTimedOut` and the last-good snapshot
keeps serving; one that had already fetched its rows, or failed, before an overrun in its cursor
close keeps that outcome. A large set whose whole statement takes longer than the value, though
each call is quick, now fails where it synced before; raise `statement_timeout` on it.

A cursor refused with `HYC00` or `HY092` is now read as the driver refusing `statement_timeout`
only where the pool set a non-zero value and the connection's driver handle holds a query timeout.
The rule is one shared classifier, so the `DatabaseRef` sync and every DATABASE connection path
that classifies a refused cursor read it alike.
