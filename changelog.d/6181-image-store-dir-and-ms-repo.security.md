- **The engine image's store directory is owner-only, and the SQL Server variant keeps no Microsoft
  apt repo.** `docker/Dockerfile` now makes `/var/lib/mefor` mode `0700` in the image, so no
  other unprivileged account in the container may list or enter it there. A new, empty Docker
  volume mounted over it copies that mode; a mount that does not copy it keeps its own, at least a
  bind mount, an existing volume and a Kubernetes volume set by the kubelet under `fsGroup`. An
  engine run as any unprivileged uid other than 10001 can no longer reach anything below that
  directory. The
  `runtime-sqlserver` stage now removes the Microsoft source list and keyring in the same layer
  that installs the ODBC driver, so an image built `FROM` it that needs that repo, to upgrade
  `msodbcsql18` for example, must add the list and key again. The Microsoft key is still not
  pinned to a fingerprint; `docker/Dockerfile` says why. (`BACKLOG #6181`)
