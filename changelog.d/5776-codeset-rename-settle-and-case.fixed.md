- **`messagefoundry codeset` settles a cut-off rename, and finds a table spelled `N.CSV`.** An
  interrupt or an unexpected error after a reference write failed, while the references were read
  again or the error was built, used to leave the table under its new name, in one case with
  nothing logged, even when every reference still read the old name. The references are now read
  once more and the table moves back when none is left rewritten. A log line says `interrupted`
  only for an interrupt, and names any other error by its type. The error for a write whose files
  were all restored names those files, and other paths under the config dir such as an edit
  lock's, relative to the config dir. `show`, `upsert`, `rename` and `remove` now find a table
  whose extension differs from `.csv`/`.toml` only in case, as the loader reads it, on a
  case-sensitive file system too, and there the loader takes `N.policy.toml` beside `N.CSV` as its
  policy rather than also as a code set of its own. (`BACKLOG #5776`)
