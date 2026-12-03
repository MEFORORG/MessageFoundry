- **A failed `restore` logs at ERROR a store its rollback left at `--to`, and retries the
  rollback's first removal of it.** At least where the failure handler itself raised before its
  rollback, a store left at `--to` went unreported; the rollback now logs one at ERROR on at least
  that path, except where the handler had already relabelled the staged copy `rollback-failed`,
  whose own ERROR line names the store.
  The rollback's first unlink of the placed store, where it is refused, is retried, as for a
  scanner's brief hold, before the staging teardown, and only while `--to` still reads with the
  identity the first refused attempt found there. The read and the unlink are two calls, so a file
  swapped in between them is not detected. Where that identity cannot be read, the loop does not
  retry it. Where it reads inode 0, as some volumes report for every file and Windows reports for
  a delete-pending one, the loop never unlinks it again and only reads it again, counting the
  store removed if the name goes. Where `--to` reads as another file, or as any file after an
  inode-0 read, neither the loop nor the rest of the rollback unlinks it, and the store is not
  counted removed: the restore logs it at ERROR, and at least where the failure is reported as a
  refusal, the refusal names it and asks the operator to check what is there before deleting
  anything, since it may be another restore's store. A volume whose client mints inode numbers can
  read this restore's own store that way. A refused attempt is logged
  even where the store is gone by a later one. Otherwise the rollback's later removal of the
  placed store, after the staging teardown, and those of config members, are still tried once by
  path and are not checked that way. A staged store placed by a copy is no longer kept as a second name for the placed
  store, whatever a same-file check would answer, so the teardown empties it as the plaintext copy
  it is.
  (`BACKLOG #8251`)
