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
  a delete-pending one, the loop never unlinks it again and only reads it again, in case the
  name goes; a later read that gives back the identity the first refused attempt found is only
  read again too, and where the name stays the rollback's later removal unlinks it by path.
  Where a read of `--to`, or the loop's own unlink of it, answers that the name is not there,
  which a share blip can answer while the store is still there, the store is not counted
  removed: the rollback reads `--to` again after the staging teardown and never unlinks it by
  path, and where a file is there it logs it at ERROR, at least where the failure is reported
  as a refusal names it and asks the operator to check what is there before deleting anything.
  A staged copy still spared after such a read has its name dropped before the staging teardown,
  since dropping a name never empties the store it shares. Where that drop is refused, the copy
  stays spared, so the teardown never truncates or removes it, under a `vanished-store` marker
  saying it may be a second name for a store still at `--to` and is to be checked before anything
  is deleted, and the ERROR line and the refusal name it. Where the refusal follows a rollback of
  a placed store, which can remove a staged copy after the teardown spared it, it asks for the
  staging directory with "if it is still there, delete it". Where `--to` reads with a known identity other than the one the first
  refused attempt found, or, where that first read was inode 0, with any known identity, which
  then could not be compared, neither the loop nor the rest of the rollback unlinks it, and the
  store is not counted removed: the restore logs it at ERROR, and at least where the failure is
  reported as a refusal, the refusal names it and asks the operator to check what is there before
  deleting anything, since it may be another restore's store. A volume whose client mints inode
  numbers can read this restore's own store that way. Where the rollback leaves a file at `--to`
  for any other reason, the refusal asks the same check rather than a deletion, since the loop may
  not have been able to tell that file from the store. A refused attempt is logged
  even where the store is gone by a later one. Otherwise the rollback's later removal of the
  placed store, after the staging teardown, and those of config members, are still tried once by
  path and are not checked that way. A staged store placed by a copy is no longer kept as a second name for the placed
  store, whatever a same-file check would answer, so the teardown empties it as the plaintext copy
  it is.
  (`BACKLOG #8251`)
