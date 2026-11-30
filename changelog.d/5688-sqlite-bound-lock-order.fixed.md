- **An attachment put can no longer deadlock the SQLite store's writers.** `put_attachment`
  reserved its AES-GCM invocations with the bound's pass lock held and then waited on the store's
  writer lock, the reverse of the order a checkpoint takes them in. A checkpoint that took the
  writer lock while the put held the pass lock wedged both, and every later writer with them; no
  other writer was needed for that. The put now takes the writer lock first, as the checkpoint, the
  at-open seal and the rotation batch do. (BACKLOG #5688)
