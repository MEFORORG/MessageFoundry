- **A `.mfbak` archive is refused when a frame other than the last does not hold exactly the
  header's chunk size**, an empty frame included, even when its tag authenticates. The writer fills
  every frame but the last, so such a frame is not its output, and a run of empty frames added
  nothing to the restore's plaintext ceiling. (`BACKLOG #6266`)
- **A DR backup's archive frames are held to the AES-GCM invocations their key has left.** The
  backup reads the key's persisted invocation total first, with the frames it has sealed and not yet
  charged. If it cannot read that total, it refuses with kind `encrypt` and seals no frame: check
  the store and run the backup again by hand, because the scheduler does not try again until its
  next scheduled day. It refuses with kind `encrypt` before the snapshot when the key has none left, and before
  sealing any frame when the archive needs more than are left. Rotate the store key, then back up
  again. The figure is read before the run, not reserved, so another sealer on the same key during
  the run is not counted against it. (`BACKLOG #6266`)
