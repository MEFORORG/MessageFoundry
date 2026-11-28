- **A config load checks the folders above a linked member.** Where a path on the config trust
  list is a link, the load now also checks each folder above that link's target, above the folder
  holding it, and above each folder and link the link walk names, by the same rule as the config
  directory. A folder above that another account can write refuses the load, as the config
  directory would; the dev/test escape downgrades that refusal as it does the rule's others. The
  folders above the config directory itself are still not checked, as before, except above the
  real folder a linked config directory leads to. A path on the list that is a Windows
  name-surrogate reparse point other than a symbolic link or a junction is now walked as a link
  and refused, past the escape ([SERVICE.md](../docs/SERVICE.md)). (`BACKLOG #2596`)
