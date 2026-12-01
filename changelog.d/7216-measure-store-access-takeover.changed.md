- **`scripts/service/measure-store-access.ps1` no longer takes over a host's service or data
  directory.** It refuses to start, before it deletes or writes anything, when a service named
  `-ServiceName` is registered, is marked for deletion or has a registry key it cannot read; when
  `-DataDir` is a volume root or already exists; or when a folder it or the installer would write
  into already exists (`-DataDir` with `-settings` or `-secrets` after its name, and its config
  folder under the temp directory). It reads the registration again just before the install, and
  creates those folders without adopting one that appeared in between. It no longer deletes
  `-DataDir`, so a second run with the same `-DataDir` is refused until the folders are removed by
  hand. Its cleanup uninstalls a registration only when the run reached its install, then waits
  for it to be gone and reds the run when it is not. The service's environment list is now the
  installer's with the run's settings merged over it, so the engine keeps the secrets directory
  the installer named. The embedded probe uses no proxy, follows no redirect, and refuses a reply
  over 64 KiB as its own failure. Child arguments are quoted by the Windows argv rules. The
  `windows-service-smoke` store-access arms each pass their own `-ServiceName`.
  (`BACKLOG #7216`, `BACKLOG #8198`, `BACKLOG #6185`, `BACKLOG #6186`)
