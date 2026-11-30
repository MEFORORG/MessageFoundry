- **The engine image's store directory is owner-only, and the SQL Server variant keeps no Microsoft
  apt repo.** `docker/Dockerfile` now makes `/var/lib/mefor` mode `0700` in the image, so no
  account in the container but the engine's uid 10001 (and root) may list or enter it there. A
  Kubernetes volume with `fsGroup` mounted over it keeps the kubelet's mode. The `runtime-sqlserver`
  stage now removes the Microsoft source list and keyring in the same layer that installs the
  ODBC driver. The Microsoft key is still not pinned to a fingerprint; `docker/Dockerfile` says
  why. (`BACKLOG #6181`)
