- **The VS Code extension's writers check a Windows alias of the workspace folder by link.** On
  Windows, a path setting spelled outside the workspace folder only as an alias a Win32 open maps
  into it, at least a `\\?\` or `\\.\` prefix or a folder name ending in a dot or a space, is now
  checked as the path that open reaches, so a link or junction inside the folder that leads out of
  it is refused there as it is for the plain spelling. A device path naming no drive or share, such
  as `\\?\Volume{...}`, is refused. Off Windows, a folder spelled in another case on a
  case-insensitive volume is still not probed. (`BACKLOG #5404`)
