- **A failed `restore` logs a placed store its rollback could not remove at ERROR, and retries
  its first removal.** At least where the failure handler itself raised before its rollback, a
  store left at `--to` went unreported; the rollback now logs one at ERROR on at least that path,
  except where the handler had already relabelled the staged copy `rollback-failed`, whose own
  ERROR line names the store.
  The rollback's first unlink of the placed store is retried, as for a scanner's brief hold,
  before the staging teardown, and only while `--to` still names the file the first refused
  attempt found there; where that file cannot be read, it is not retried. Its later removals, and
  those of config members, are still tried once and are not checked that way. A staged
  store placed by a copy is no longer kept as a second name for the placed store, whatever a
  same-file check would answer, so the teardown empties it as the plaintext copy it is.
  (`BACKLOG #8251`)
