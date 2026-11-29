- **On Windows, a trust anchor whose path the check cannot read as the file the engine opens is now
  refused at `[security].enforcement = enforce` even with a matching pin.** This covers at least a
  DOS device name such as `NUL` used as a folder, a reserved name after a `\\?\`, `\\.\` or `\??\`
  prefix, a name ending in a dot or a space, a stream name, a device path the check does not read,
  and a link or `subst` drive target it does not read. Each one is audited as `path_insecure`, and
  the refusal names one fix: move the anchor and name it by a plain path. A device-prefixed path
  holding a reserved name is walked up to that name, so a folder above it that another account can
  write is judged and refuses. At least a share, a name the host could not read, and a volume the
  check cannot judge stay indeterminate, and a matching pin still loads them. (`BACKLOG #5197`)
