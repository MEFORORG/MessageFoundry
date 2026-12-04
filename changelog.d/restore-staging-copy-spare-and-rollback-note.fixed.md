- **A failed `restore` decides whether its staged store is a name for the placed store from how
  it placed it, not from a same-file test.** Where the placement failed after the store was placed,
  that test decided whether the staged store stayed spared, and a volume can answer it wrongly or
  not at all. After a copy placement an unanswered test kept the staged store spared as a name for
  the placed store; where the rollback could not remove that store and the staged store's own name
  could not be removed either, its marker was relabelled `rollback-failed` and the refusal called it
  a second name for the placed store. It is the copy's source, so it is now unspared. After a link
  placement a wrong answer unspared a live second name for the placed store, which the staging
  teardown could then empty, and with it the placed store, on a volume that hard-links and reports
  one link. It now stays spared. The restore staging lifecycle moved out of the `mefor-restore-*`
  row of [PHI.md](../docs/PHI.md) §2 into its own §3 subsection. (`BACKLOG #5617`)
