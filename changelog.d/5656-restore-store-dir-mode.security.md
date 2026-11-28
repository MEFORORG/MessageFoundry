- **A store folder `dr restore --to` creates has no group or other write bit on POSIX.** The
  restore created a missing folder for its `--to` store path with the umask's mode, so under a
  umask of 002 it came out group-writable, and the key-file check then refused the TLS key the
  engine mints there on the next start. The staging root a restore, backup or verify run creates,
  that folder among them, is now created at 0755 at most, the rule the engine's own state
  directory follows; a missing folder above it still takes the umask's mode, and on Windows it
  still inherits its parent's access list (vault BACKLOG #5656).
