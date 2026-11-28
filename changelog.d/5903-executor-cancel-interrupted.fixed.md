- **A release whose operation is cancelled on its own answers as an interrupted release, and a
  stranded row is given its recovery step.** When an approval's release operation raises a
  cancellation while the approve request itself is not being cancelled, the gate still records the
  release interrupted, and now answers with the handled "interrupted" 503 (or the console's page on
  `/ui`), carrying the release sentence, rather than a bare cancellation that escaped the API's
  exception handling. An approve that is itself cancelled still gets its cancellation. The release
  sentence and the 503 for a cut-off claim now also say what to do with a row left executing: read
  `GET /approvals/executing` on the engine API, which says whether the row can be interrupted; a
  restart of the engine that claimed it moves it to interrupted only when that engine comes back
  under the same claim owner. The cut-off claim's answer says to resolve it as effects not applied,
  since its operation never ran. The approval states table in `docs/SECURITY.md` names the new case.
  (`BACKLOG #5903`)
