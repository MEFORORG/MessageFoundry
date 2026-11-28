- **A release whose operation is cancelled on its own answers as an interrupted release, and a
  stranded row is given its recovery step.** When an approval's release operation raises a
  cancellation while the approve request itself is not being cancelled, the gate still records the
  release interrupted, and now answers with the handled "interrupted" 503 (or the console's page on
  `/ui`), carrying the release sentence, rather than a bare cancellation that escaped the API's
  exception handling. An approve that is itself cancelled still gets its cancellation. The release
  sentence and the 503 for a cut-off claim now also say what to do with a row left executing:
  restart this engine, whose start-up reconcile moves it to interrupted with no attestation, then
  resolve it with what the audit log shows, and do not interrupt it by hand while this engine runs.
  (`BACKLOG #5903`)
