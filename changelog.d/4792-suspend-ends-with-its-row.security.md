- **An alert suspend whose alert closes while the suspend is written no longer mutes the next
  incident, when the engine process that applies the suspend saw the close.** The running notifier
  dropped the closed row's mute when the resolve landed, but a suspend applied after that, by
  `POST /alerts/{id}/suspend` or by the startup prime, stayed and muted the next stop until its
  window ended. Both now drop it after an operator resolve through that process's API, or an
  auto-resolve its notifier wrote. A close made by another node or engine shard, or written
  straight to the store, is not seen there, and its suspend still mutes until its window ends.
  The check is per alert key, so it can also drop a suspend whose own row is still open; the
  stored suspend stands and a restart applies it again. When the route drops the mute, its reply
  carries the header `X-MessageFoundry-Suspend: dropped-in-memory`, and the route's drop is logged
  at `WARNING`. The web console's suspend button does not show the header, so there that line,
  which names the alert key, is the record. (`BACKLOG #4792`)
