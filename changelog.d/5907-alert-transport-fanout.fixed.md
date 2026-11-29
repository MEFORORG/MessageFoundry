- **Each alert transport now drains its own bounded queue.** The alert notifier handled one alert
  at a time and waited for every transport it went to, so a hung webhook held every later alert
  from a healthy email relay. Each alert now goes straight onto the queue of each transport its
  rule selected, up to 1000 alerts per transport, each drained by its own task. A full queue
  refuses the alert for that transport only, logged as a WARNING that names the transport, the
  event type and that transport's drop count. Start, close and a cut close keep their earlier
  behaviour. (`BACKLOG #5907`)
