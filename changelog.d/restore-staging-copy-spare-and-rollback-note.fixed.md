- **`restore` no longer labels a copy placement's staged store a second name for the placed
  store.** Where links are unavailable and the store is placed by a copy, and the placement then
  failed while the test of whether the two names are one file could not answer, the staged store
  stayed spared as a name for the placed store; where the rollback could not remove that store, its
  marker was relabelled `rollback-failed` and the refusal called it a second name for it. The file
  at `--to` is the copy itself, so the staged store is now unspared, as it is where that test
  answers. Where a failed restore's own failure handling raised before its rollback ran, a placed
  store the later rollback could not remove is now attached to that failure as an exception note,
  worded as the refusal names it, for a caller that reads notes. No CLI output prints that note:
  the operator's signal for a store left at `--to` remains the existing WARNING log line that names
  the partially restored store it could not remove. The restore staging lifecycle moved out of the
  `mefor-restore-*` row of [PHI.md](../docs/PHI.md) §2 into its own §3 subsection. (`BACKLOG
  #5617`)
