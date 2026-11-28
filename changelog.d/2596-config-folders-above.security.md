- **A config load checks every folder above a linked member.** Where a path on the config trust
  list is a link, the load now also checks each folder above that link's target, above the folder
  holding it, and above each folder and link the link walk names, up to the root, by the same
  rule as the config directory. A folder above that another account can write refuses the load,
  as the config directory would; the dev/test escape downgrades that refusal as it does the rule's
  others. On Windows a volume root as Windows ships it lets Authenticated Users add a folder, so
  there a link in the config directory, or a config directory that is a link, now refuses the
  load. A path on the list that is a Windows name-surrogate reparse point other than a symbolic
  link or a junction is now walked as a link and refused, past the escape. With no link on the
  list, the folders above the config directory are still not checked
  ([SERVICE.md](../docs/SERVICE.md)). (`BACKLOG #2596`)
