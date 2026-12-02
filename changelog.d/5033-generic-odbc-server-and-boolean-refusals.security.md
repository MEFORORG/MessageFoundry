- **The generic ODBC dialect now refuses a padded `server`, and a boolean `server`, `database` or
  `username`, as the 0.5.3 notes already said it did.** Those notes listed both refusals, but the
  code checked a boolean only in an `odbc_params` value and did not check `server` for padding, so
  `server = " db"` and `database = true` still built a connection string. A `server` that starts
  or ends with a space is now refused, and the refusal says to remove the space. A boolean
  `server`, `database` or `username`, `false` included, is now refused, and the refusal says to
  write the value as a string; before, a `false` database or user name was left out of the string
  with no message. An empty or blank `server` was already refused as naming no host. An empty
  `database` or `username` is still read as unset and left out of the string, as before; a blank
  or padded one is refused, as before. Each refusal
  names the setting and the connection, never the value. (`BACKLOG #5033`)
