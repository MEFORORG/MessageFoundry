- **A backup on a full local volume now frees a killed run's leftover before its space check.**
  When no owner probe can be written in the staging root, the early sweep used to go by the
  process's owner only where the staging root itself carried it, so on the default Windows install,
  whose data dir Administrators own, every later run would refuse with kind `space`. On a volume
  proven local it now goes by the owner a new entry there gets, read without a write: the effective
  uid on POSIX, the process token's default owner on Windows, whoever owns the root. A network
  share, and a volume whose kind cannot be read, keep the root-owner gate. The OS temp dir's sweep
  reads its owner the same way when its own probe cannot be written. What this trusts is stated in
  the staging row of [PHI.md](../docs/PHI.md) section 2. (`BACKLOG #6633`)
