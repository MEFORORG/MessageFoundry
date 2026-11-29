- **A cluster promotion reads the lease before each of its store steps and every listener bind.** A node
  that loses its lease during its bring-up now stops before the next step, with an ERROR naming
  the step and the lease state: the in-flight recovery, the state cache re-read, the three
  dead-letter sweeps, the reference-set materialize, and the graph start; store work inside the
  runner's start, such as its anchor checks and dispatcher seeds, has no read of its own. Each skipped step runs
  again at the next promotion. Every listener bind, at start, promotion, reload, a reload's
  rollback and a runtime start, reads the lease right before it binds, and again once the bind
  returns; a listener that bound after the lease was lost is released before it is registered,
  or, if its release fails, left registered for the demotion teardown.
  So a lease lost after a reload's own second read is now refused at the bind, and the reload's
  rollback binds none of the previous graph's listeners on such a node. A DR activation also
  reads the lease before writing its seed marker, after the store recovery.
  (`BACKLOG #5906`)
