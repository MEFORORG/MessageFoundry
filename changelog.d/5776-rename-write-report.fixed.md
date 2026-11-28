- **A failed rename write reports what it left, read from the files.** A restore that raised after
  its rename had put the old bytes back, as a failed directory sync would, was reported as still
  holding the new name; each restore that raises is now read again, and a file that cannot be read
  back is reported as not read back as either version rather than as holding the new name. A
  Ctrl-C between two reference writes, outside either write, now restores the files written
  before it propagates. The `messagefoundry codeset rename` error for a write it could not fully
  restore names the reference whose write failed, relative to the config dir, and the log for a
  cut-off rename says a changed reference may name the new table, since another editor's change
  counts as left rewritten too. (`BACKLOG #5776`)
