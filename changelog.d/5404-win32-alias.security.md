- **The VS Code extension's writers check a Windows alias of the workspace folder.** On Windows, a
  path setting spelled outside the workspace folder only as an alias that a Win32 open may map into
  it is no longer skipped. A `\\?\` or `\??\` prefix, which an open takes as written, is checked as
  the path after it, so a link or junction inside the folder that leads out of it is refused there
  as it is for the plain spelling. A spelling that Windows path normalization may map into the
  folder, through another device prefix such as `\\.\` or `//?/`, or a folder name ending in a dot
  or a space, is refused. So is a device path naming no drive or share, such as `\\?\Volume{...}`.
  At least an 8.3 short name of the folder or an ancestor is still not mapped, and off Windows a
  folder spelled in another case on a case-insensitive volume is still not probed. (`BACKLOG #5404`)
