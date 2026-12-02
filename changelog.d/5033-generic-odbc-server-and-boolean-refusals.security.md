- **The generic ODBC dialect now refuses a padded `server`, and a boolean `server`, `database` or
  `username`, as the 0.5.3 notes already said it did.** Those notes listed both refusals, but the
  code checked a boolean only in an `odbc_params` value and did not check `server` for padding, so
  `server = " db"` and code-first `database=True` still built a connection string. A TOML boolean
  on those settings was already refused when `connections.toml` was loaded. A `server` that starts
  or ends with a space, and a boolean `server`, `database` or `username`, `False` included, are
  now refused when the connection is built rather than sent; before, a `False` database or user
  name was left out of the string with no message. An empty or blank `server` was already refused
  as naming no host. An empty `database` or `username` is still read as unset and left out of the
  string, as before; a blank or padded one is refused, as before. (`BACKLOG #5033`)
