- **A failed `restore` reports a placed store it could not remove on every path, and retries its
  removal first.** Where the failure handler itself raised before its rollback, a store left at
  `--to` went unreported; it is now logged at ERROR. The rollback retries a refused unlink of the
  placed store, as a scanner's brief hold, before the staging teardown, rather than once. A staged
  store placed by a copy is no longer kept as a second name for the placed store when a same-file
  check cannot be answered, so the teardown empties it as the plaintext copy it is.
  (`BACKLOG #8251`)
