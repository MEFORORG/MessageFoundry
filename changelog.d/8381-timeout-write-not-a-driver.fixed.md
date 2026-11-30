- **A DATABASE `statement_timeout` write that fails with an error whose class is not a database
  driver's no longer blames the driver.** The borrow is still refused as a configuration fault,
  as before, but its text names the error's type and no longer tells the operator to set
  `statement_timeout = 0`, and a stopped send lane names the engine's ODBC binding as what to
  fix, or this connection's `statement_timeout` where the driver cannot take a query timeout.
  (`BACKLOG #8381`)
