- **`scripts/service/measure-store-access.ps1` no longer deletes `-DataDir` or reinstalls over an
  existing service.** It refuses to start, before it deletes or writes anything, at least when a
  service named `-ServiceName` is registered, is marked for deletion or has a registry key it
  cannot read; when `-DataDir` is a volume root or already exists; or when a folder it or the
  installer would write into already exists (`-DataDir` with `-settings` or `-secrets` after its
  name, and its config folder under the temp directory); or when another service already holds
  the display name the installer sets, read from the installer itself. It reads the registration
  again just before the install, and creates `-DataDir`, the `-settings` folder and its config
  folder without `-Force`, which narrows the window in which one made after the preflight could
  be adopted but does not close it. The installer, not the script, creates the `-secrets` folder.
  It
  leaves `-DataDir` and those folders behind, so a second run with the same `-DataDir` or the same
  `-Order` is refused until they are removed by hand. It still deletes its temp work folder, and
  the installer it runs still re-owns and locks this checkout's environments folder. Its cleanup
  uninstalls a registration only when the run reached its install, then waits for it to be gone
  and reds the run when it is not. The service's environment list is now the installer's with the
  run's settings merged over it, so the engine keeps the secrets directory the installer named.
  The embedded probe uses no proxy, follows no redirect, and refuses a reply over 64 KiB as its
  own failure. Child arguments are quoted by the Windows argv rules. The `windows-service-smoke`
  store-access arms each pass their own `-ServiceName`.
  (`BACKLOG #7216`, `BACKLOG #8198`, `BACKLOG #6185`, `BACKLOG #6186`)
