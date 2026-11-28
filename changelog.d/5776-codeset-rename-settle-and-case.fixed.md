- **`messagefoundry codeset` settles a cut-off rename, and finds a table spelled `N.CSV`.** An
  interrupt or an unexpected error after a reference write failed, while the references were read
  again or the error was built, used to leave the table under its new name, in one case with
  nothing logged, even when every reference still read the old name. The references are now read
  once more and the table moves back when none is left rewritten. A log line says `interrupted`
  only for an interrupt, and names any other error by its type. The error for a write whose files
  were all restored names those files relative to the config dir, not by host path. `show`,
  `rename` and `remove` now find a table whose extension differs from `.csv`/`.toml` only in case,
  as the loader reads it, on a case-sensitive file system too. (`BACKLOG #5776`)
