- **The certificate expiry monitor raises each alert as soon as it judges the file, and pages
  when a scan stalls.** A scan pass runs in the monitor's own worker thread, so a certificate or
  CRL read that blocks no longer holds a worker the rest of the engine shares, and the files
  judged before it raise their alerts without waiting for it. A pass still running after five minutes raises the new
  `cert_monitor_stalled` alert, which an `[[alerts.rules]]` entry can route, and raises it again
  every five minutes while it runs. Stopping the engine waits up to one second for a scan's
  thread to end. (`BACKLOG #5885`)
