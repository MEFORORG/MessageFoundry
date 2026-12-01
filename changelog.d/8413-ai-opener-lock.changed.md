- **An AI assist call whose endpoint resolves a `[tls]` anchor that narrows nothing no longer
  takes the app's opener-slot lock** when the slot is empty and no build is in flight. At least
  with no `[tls]` file set, or for a loopback endpoint, the anchor narrows nothing.
  (`BACKLOG #8413`)
