- **A service-account bind the directory refused now reads as a fault in the configuration, not
  an outage.** A bind of `[auth].ad_bind_dn` refused with `invalidCredentials` (49), such as a
  wrong or expired service password or a locked-out service account, read to the session
  reconciler as the directory being unavailable, which pages only once an outage has lasted
  `[auth].ad_reconcile_outage_passes` passes, although its own message said the setting had to be
  fixed. It now reads as misconfigured, as a refused code that points at the configured DN already
  did, so it raises the `ad_reconcile_aborted` alert with reason `directory_misconfigured` on every
  pass that probes, and a pass with no other answer aborts as `directory_misconfigured`. That alert
  has no inverse, so an operator resolves it by hand, a lockout that clears in the directory
  included. Neither reading strikes or revokes an account. At least one other effect follows: an
  account so refused counts as unanswered, so it holds back the clear of an open breaker or hold
  alert until it is read again. The alert's text now names the bind password, and the refusal's
  message says the engine reads it as a fault in the configuration. (`BACKLOG #8161`)
