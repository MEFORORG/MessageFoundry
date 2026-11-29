- **A failed backup's `dr_backup` audit row records a staging leftover whole, in a
  `staging_leftover` field**, as a good run's row already did. Its `error` is now the failure
  alone, so the 200-character cut there keeps the archive's `.part` name and the cause, which the
  leftover leading the message used to push past it. The alert still leads with the leftover.
  (`BACKLOG #5887`)
