- **Each queue-row refusal cause now alerts under its own subject.** Before, only a corrupt cell
  had its own `integrity_drift` subject, `queue-corrupt` (`BACKLOG #5884`), and every other cause
  alerted under `queue-tag`, so a wave of one of them, such as Vault Transit refusing every older
  row with a verdict that is not an authentication failure, could start that subject's cooldown
  and hold back a real tag-drift page. Now only a failed tag alerts under `queue-tag`; each other
  cause alerts under `queue-<cause>`, for example `queue-unknown`, `queue-blank` and
  `queue-ref-not-delivered`, as `queue_alert_table` in `store/queue_tag.py` names them. An alert
  rule or route keyed on `queue-tag` for those causes needs the new subjects. The report also
  names a stage the store does not write as `unrecognised-stage` in its WARNING and alert (the
  audit row keeps the value), still raises its alert when its own audit write is cancelled, and
  logs an engine bug in that write with its frames, and a corrupt cell's error now begins
  `integrity:` as the others do. (`BACKLOG #8264`)
