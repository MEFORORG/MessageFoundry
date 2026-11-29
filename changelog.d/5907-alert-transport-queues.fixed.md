- **Each alert transport now drains its own bounded queue.** The alert notifier handled one alert
  at a time and waited for every transport it went to, so a hung webhook held every later alert
  from a healthy email relay. Each transport now has its own queue of up to 1000 alerts and its own
  task. A full queue refuses the alert for that transport only, counted in
  `NotifierAlertSink.transport_dropped` and logged as a WARNING naming the transport. A close logs,
  per queue, how many alerts were still queued once nothing would send them. (`BACKLOG #5907`)
