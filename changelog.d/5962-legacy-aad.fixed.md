- **A store cell sealed before the cell-key spelling change still opens on the AES-GCM cipher.**
  BACKLOG #5962 changed how an integral float in a cell's key, such as a timestamp of `1000.0`, is
  spelled into its associated data, so a message event detail or connection event reason sealed
  before it would have failed its tag on every read and rotation. When the current spelling fails
  under every key, the AES-GCM cipher now walks every configured key again under the old spelling of that same key, and a
  rotation to a new key re-seals the cell under the current spelling. The Vault Transit cipher does
  not try the old spelling. (`BACKLOG #5962`, `#5662`, `#5669`)
