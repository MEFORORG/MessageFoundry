- **A FILE source retries a reject whose move failed with Windows `ERROR_REM_NOT_LIST` (51) on the
  short wait.** The source judged that code lasting, so such a reject waited the long back-off,
  while the engine's shared list of network-loss codes, which the source now reads, names 51
  beside the other lost-share codes it already treated as clearing by themselves. A stat that
  fails with 51 after such a move is likewise no longer read as the file having gone, so the
  reject is kept, as it already was for the other lost-share codes.
  (`BACKLOG #5717`)
