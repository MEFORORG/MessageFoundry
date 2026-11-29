- **The VS Code extension's link check places a Windows path setting by where it really is, not
  only by how it is spelled.** On Windows, a path setting spelled outside the workspace folder was
  skipped by the link check that the writers, and at least the alert list, the cert inventory and
  the offline AI policy, run, even where it reaches the folder by another spelling. The checks of
  the value as spelled are unchanged, so every value they refused is still refused, and on a Windows
  host at least these refusals are added. A value spelled outside the folder is read folder by
  folder, by real path and by device and file id, and when it reaches the folder it is checked as
  the same path spelled from the folder, so a link or junction inside the folder that leads out of
  it is refused there too. A junction onto the folder from outside it and the `X$` admin share of
  the folder's drive on localhost were measured to be placed. Before any read, a value spelled
  outside the folder is refused when a server, share, folder or file name on it ends in a dot or a
  space, holds a colon, or is a Windows device name, and a value is refused when it has a device
  prefix such as `\\?\`, `\??\` or `\\.\` that is not followed by a drive and a separator or by
  `UNC`; a kept prefix is checked as the path after it, and refused when that path climbs with
  `..`. A value spelled outside the folder whose placement cannot be read, at least for a dangling link on it, a folder that
  cannot be read, or a workspace folder that does not exist, is refused, and the refusal names the
  cause and the remedy. At least an alias whose real path passes through a link the repository holds,
  and on a file system that keeps no file ids an alias only a file id would place, are still not
  checked; an 8.3 short name and a subst or mapped drive are unmeasured. Off Windows, a folder
  spelled in another case on a case-insensitive volume is still not probed. (`BACKLOG #5404`)
