- **The VS Code extension's link check covers at least some Windows aliases of the workspace folder.**
  On Windows, a path setting spelled outside the workspace folder was skipped by the link check that
  the writers, and at least the alert list, the cert inventory and the offline AI policy, run, even
  where Windows opens it inside the folder. Now a `\\?\` or `\??\` path spelled inside
  the folder after its prefix is checked as that path, so a link or junction inside the folder that
  leads out of it is refused there as it is for the plain spelling. Any other spelling is refused
  when a reading of it by spelling alone lands inside the folder. That reading drops a device prefix
  such as `\\.\` or `//?/`, so a `..` may climb past its drive. It drops an NTFS stream suffix such
  as `::$INDEX_ALLOCATION`. It drops the trailing dots and spaces of every name, a server and share
  name included. It reads an `X$` admin share, on any server, as the local drive. The workspace folder is read the same
  way too, so a folder opened through an `X$` share is matched. A device path naming no drive or
  share, such as `\\?\Volume{...}`, is refused too: spell such a path with its drive letter or
  share. At least an 8.3 short name, a subst or mapped drive, a server alias of another share, and
  any normalization that reading does not reproduce are still not checked. Off Windows, a folder
  spelled in another case on a case-insensitive volume is still not probed. (`BACKLOG #5404`)
