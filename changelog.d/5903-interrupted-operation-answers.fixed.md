- **An operation cut off before it answered is answered as a page on the web console, and only a
  release's 503 carries the release sentence.** When an outliving operation is cancelled while its
  request still waits, at least by the shutdown drain, a `/ui` request now gets the console's
  "Operation interrupted" page, which shows the engine's own explanation, rather than the engine's raw JSON. That covers at least the approve,
  upload and upload delete routes, and any other `/ui` route that lets the error reach the app's
  handler. A `/ui` bulk control or bulk purge reports such a target as "outcome unknown" in its
  results, not as "error". A path outside `/ui` still gets the JSON 503. The 503 names the
  operation that was cut off, and every label the approval gate's shielded writes use carries the
  approval id, so a cut shielded write names its approval too. Those include at least the request
  and resolve writes; of the reject paths, only the reject of a request that failed its seal goes
  through them. Only the release sentence is limited to a release. When the release's operation may not have finished, it tells
  the operator to read the approval's state, and to resolve it if it reads interrupted. When the
  operation had finished and only its record write was cut, it says so, and says that a row left
  executing is moved to interrupted, with no attestation, by a restart of the engine that claimed it
  when that engine comes back under the same claim owner, and is then resolved. The approval gate's own shielded writes and its
  claim now answer such a cancellation as a handled error too, rather than a bare cancellation
  that escaped the API's exception handling: a cut-off write is still logged at ERROR by the gate,
  and a cut-off claim answers 503 naming the claim, not a store failure. A request that is itself
  being cancelled still gets its cancellation. (`BACKLOG #5903`)
