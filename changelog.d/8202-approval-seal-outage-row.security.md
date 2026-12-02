- **An approval request whose seal Vault transit cannot check may now get a best-effort,
  throttled audit row under the actor `system`.** Under `[store].cipher_provider =
  "vault_transit"`, the approval gate's Outage at a request's seal check pages, logs and refuses
  as before, and also tries an `approval.seal_check_unavailable` row, without the 503 waiting on
  it. The row names the request, not who was refused, and may not be written: it is not tried after
  an error that chains an `OSError` (at least a connection error, a timeout, a TLS handshake or
  certificate-verification failure, a missing CA file, or a reply head the HTTP client could not
  parse) or a gateway or server
  timeout reply (HTTP 408 or 504), at most one is tried per request per interval, and the write can fail.
  A row that is not tried after such an error, or that is tried and fails, is logged at ERROR and
  paged as a lost audit row. A write cancelled when the engine's loop stops is logged at ERROR and
  not paged, and a refusal the throttle skips logs and pages no row of its own. The page, log line and 503
  text no longer say the request was refused, that nothing was done, or that Vault did not
  answer. (`BACKLOG #8202`)
