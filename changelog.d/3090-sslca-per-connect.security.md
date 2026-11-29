- **A generic DATABASE connection's `odbc_params` `sslca` is checked again at every pool
  connect.** Before this the lane check judged the file when the lane was built, and the pool's
  later connects, at its first fill, at a grow and at a replacement, handed the driver the file
  with no check. Now each of them runs the lane check's own ACL, path and content checks, less its
  audit, on the pool's worker thread just before the driver dials, at the
  `[security].enforcement` dial the connection was built under. A file that now fails, or that
  the engine cannot read, refuses that connect. The lane check also refuses an `sslca` past the
  build's 1 MiB read cap now. What happens to the lane, and what the check still does not cover,
  is in [CONNECTIONS.md](../docs/CONNECTIONS.md), Generic ODBC. (vault `BACKLOG #3090`)
