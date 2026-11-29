- **The Windows config-source check and the restricted-file handle reader read each access-list
  entry from its own bytes.** Both took a 4-byte rights mask from every entry without checking the
  entry's own size, so an entry too short to hold its rights, at the end of the list, took them
  from whatever bytes followed the list: an object allow entry with no room for its rights could
  read as granting nothing, and the config source would pass. Both now copy the list's own bytes
  and walk them with the trust-anchor check's walk, so a granting entry too short for its rights
  or account makes the list unreadable, which refuses, and a non-granting entry is never read past
  its header. (`BACKLOG #5622`)
