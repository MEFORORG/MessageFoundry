- **A failed rename write reports what it left, read from the files.** A restore that raised was
  reported as still holding the new name without the file being read; each restore that raises is
  now read once more, a file found holding its old bytes is not reported, and one that is neither
  version or cannot be read is reported as not read back as either version rather than as holding
  the new name. A Ctrl-C between two reference writes, outside either write, now restores the
  files written before it propagates. On that path the log at `ERROR` names at least the files it
  could not restore, or, when a second Ctrl-C cuts the restore off, every file the rename may
  have written. The
  `messagefoundry codeset rename` error for a failed reference write names the reference whose
  write failed, relative to the config dir. The log for a cut-off rename names the references the
  rename rewrote apart from those changed otherwise, such as by another editor, which may name
  either table. (`BACKLOG #5776`)
