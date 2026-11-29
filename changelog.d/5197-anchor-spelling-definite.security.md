- **On Windows, a trust anchor whose path the check cannot read as the file the engine opens is now
  refused at `[security].enforcement = enforce` even with a matching pin.** This covers at least a
  DOS device name such as `NUL` used as a folder, a reserved name after a `\\?\`, `\\.\` or `\??\`
  prefix, a name ending in a dot or a space, a stream name, a device path the check does not read,
  and a link or `subst` drive target it does not read. Each one is audited as `path_insecure`.
  Before this change each was indeterminate, so a matching pin loaded it; engine PR 3392 had moved
  device names and prefixed reserved names into that class.
  A device-prefixed path holding a reserved name is again walked up to that name, so a folder above
  it that another account can write is judged and refuses. A share, a name the host could not read,
  and a volume the check cannot judge still stay indeterminate, and a matching pin still loads them.
  (`BACKLOG #5197`)
