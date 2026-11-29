- **The VS Code extension's link check places a Windows path setting by where it really is, not
  only by how it is spelled.** On Windows, a path setting spelled outside the workspace folder was
  skipped by the link check that the writers, and at least the alert list, the cert inventory and
  the offline AI policy, run, even where it reaches the folder by another spelling. The checks of
  the value as spelled are unchanged, so every value they refused is still refused, and on a Windows
  host at least these refusals are added. A value with a Windows device prefix such as `\\?\`,
  `\??\` or `\\.\` is refused: spell the path with its drive letter or share. Such a value set in
  workspace settings is also dropped by the containment every reader runs, since path.resolve reads
  `\??\UNC\srv\share\cfg` as inside a workspace folder at a drive root. A value spelled outside the
  folder is refused, before the new step reads anything, when a server, share, folder or file name
  on it ends in a dot or a space or holds a colon, or a folder or file name on it is a Windows
  device name. Otherwise it
  is read folder by folder, by real path and by device and file id, and when it reaches the folder
  it is checked as the same path spelled from the folder, so a link or junction inside the folder
  that leads out of it is refused there too. A junction onto the folder from outside it and the
  `X$` admin share of the folder's drive on localhost were measured to be placed, on Windows 11
  with standalone Node v24.20.0, not the extension host's own runtime. A value spelled
  outside the folder whose placement cannot be read, at least for a dangling link on it, a folder
  that cannot be read, or a workspace folder that does not exist, is refused, and the refusal names
  the cause and the remedy. These reads are synchronous, so a user value on an unreachable share now
  holds the extension host while they wait. At least an alias whose real path passes through a link
  the repository holds, and on a file system that keeps no file ids an alias only a file id would
  place, are still not checked; an 8.3 short name and a subst or mapped drive are unmeasured. Off
  Windows, a value spelled outside the folder is still not placed, so at least a symbolic link onto
  the folder from outside it, and a folder spelled in another case on a case-insensitive volume, are
  not checked. (`BACKLOG #5404`)
