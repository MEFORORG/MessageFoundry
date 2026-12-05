- **The POSIX trust-anchor path check can pass an anchor below an overlay `/`.** In a container
  whose `/` is an overlay mount, an anchor that is a regular file on a mount of its own of a type
  the check trusts (ext2, ext3, ext4, xfs, btrfs or tmpfs), such as a volume or a file mounted
  read-only, reached through nothing but folders on the overlay, now passes, where every anchor
  there used to answer *could not settle*. The check also reads the open file's mount id and file
  system type from the kernel and keeps the finding unless both agree with the mount table, and
  reads the table before and after the walk. Overlay anywhere else, a file baked into the image, a
  link on the overlay, and every other untrusted type stay as before. `posix_path_verdict` in
  `messagefoundry/auth/anchor_path.py` states the rule and what it does not cover;
  [docker/README.md](../docker/README.md#residuals--gotchas) says to mount trust files rather than
  bake them, and the Kubernetes manifests now mount them from a Secret. (`BACKLOG #8509`)
