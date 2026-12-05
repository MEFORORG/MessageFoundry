- **A `.mfbak` archive is refused when a frame other than the last does not hold exactly the
  header's chunk size**, an empty frame included, even when its tag authenticates. The writer fills
  every frame but the last, so such a frame is not its output, and a run of empty frames added
  nothing to the restore's plaintext ceiling. (`BACKLOG #6266`)
- **A DR backup's archive frames are held to the AES-GCM invocations their key has left.** The
  backup reads the key's persisted invocation total first, refuses with kind `encrypt` before the
  snapshot when the key has none left, and otherwise refuses at the frame that would take the key
  past its single-key ceiling, charging the frames it sealed. Rotate the store key, then back up
  again. (`BACKLOG #6266`)
