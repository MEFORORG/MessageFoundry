- **Each alert transport now drains its own bounded queue.** The alert notifier handled one alert
  at a time and waited for every transport it went to, so a hung webhook held every later alert
  from a healthy email relay. Each alert now goes straight onto the queue of each transport its
  rule selected, up to 1000 alerts per transport, each drained by its own task. A full queue
  refuses the alert for that transport only, logged as a WARNING that names the transport, the
  event type, the connection and that transport's drop count. What a close sends, keeps queued
  for a later start or cancels is unchanged, with at least these differences: a start restarts a
  transport task that had ended, logging a WARNING with its exception's type; a close no longer
  hangs on a full queue whose task had ended, and drains the healthy transports before it raises
  a transport task's end; a start after a cut close now drains what was queued after the cut;
  and a close logs a WARNING naming each transport it left alerts queued for, with their count.
  (`BACKLOG #5907`)
