- **A config load checks the folders above a linked member.** Where a path on the config trust
  list is a link, the load now also checks each folder above that link's target, above the folder
  holding it, and above each folder and link the link walk names, by the trust anchor check's rule
  for a folder in a chain: a trusted owner, and no other account that may delete or rename an
  entry in it, rename it, or change its permissions or owner. A right only to add a name passes,
  so a volume root or `C:\ProgramData` as Windows ships them, or a sticky `/tmp`, passes. That
  rule does not vet the right to write a folder's attributes, so a passing folder above is not
  shown safe from a per-directory case-sensitivity swap ([SERVICE.md](../docs/SERVICE.md) says
  what that leaves). A folder above whose owner and permissions cannot be read refuses the load. The dev/test escape
  downgrades these refusals as it does the policy's others. The folders above the config directory
  itself are still not checked, except above the real folder a linked config directory leads to.
  A path on the list that is a Windows name-surrogate reparse point other than a symbolic link or
  a junction is now walked as a link and refused, past the escape, and on POSIX a path on the list
  that cannot be stat'ed, for any reason but nothing being there, now refuses the load
  ([SERVICE.md](../docs/SERVICE.md)). (`BACKLOG #2596`)
