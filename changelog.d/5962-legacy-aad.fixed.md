- **A store cell sealed before the cell-key spelling change still opens on the AES-GCM cipher.**
  BACKLOG #5962 changed how a cell's key is spelled into its associated data, at least for an
  integral float such as a timestamp of `1000.0`, so a message event or connection event detail
  sealed before it would have failed its tag on every read and rotation. When the current spelling
  fails under every key, the AES-GCM cipher now tries the old spelling of that same key once, and a
  rotation re-seals the cell under the current spelling. The Vault Transit cipher does not try the
  old spelling. (`BACKLOG #5962`, `#5662`, `#5669`)
