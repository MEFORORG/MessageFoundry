- **The VS Code extension's writers check at least some Windows aliases of the workspace folder.**
  On Windows, a path setting spelled outside the workspace folder was skipped by the writers' link
  check even where Windows opens it inside the folder. Now a `\\?\` or `\??\` path spelled inside
  the folder after its prefix is checked as that path, so a link or junction inside the folder that
  leads out of it is refused there as it is for the plain spelling. A spelling that Windows path
  normalization may map into the folder is refused, at least through a device prefix such as `\\.\`
  or `//?/` (a `..` that climbs past its drive included), a folder name ending in a dot or a space,
  an NTFS stream suffix such as `::$INDEX_ALLOCATION`, or an `X$` admin share. So is a device path
  naming no drive or share, such as `\\?\Volume{...}`: spell such a path with its drive letter or
  share. At least an 8.3 short name, a subst or mapped drive, and a server alias of another share
  are still not mapped, and off Windows a folder spelled in another case on a case-insensitive
  volume is still not probed. (`BACKLOG #5404`)
