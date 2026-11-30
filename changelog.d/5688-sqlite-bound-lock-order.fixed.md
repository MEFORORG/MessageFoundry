- **An attachment put can no longer deadlock the SQLite store's writers.** `put_attachment`
  reserved its AES-GCM invocations with the bound's pass lock held and then waited on the store's
  writer lock, the reverse of the order a checkpoint takes them in. With a third writer holding the
  writer lock while both queued, the two could wedge each other and every later writer. Every SQLite
  path that takes both locks now takes the writer lock first.
