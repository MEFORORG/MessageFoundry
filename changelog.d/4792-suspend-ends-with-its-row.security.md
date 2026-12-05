- **An alert suspend whose alert closes while the suspend is written no longer mutes the next
  incident.** The running notifier dropped the closed row's mute when the resolve landed, but a
  suspend applied after that, by `POST /alerts/{id}/suspend` or by the startup prime, stayed and
  muted the next stop until its window ended. Both now drop it. (`BACKLOG #4792`)
