- **A service-account bind the directory refuses with invalidCredentials now pages on every
  reconcile pass.** The AD session reconciler read a wrong or expired service password
  (`[auth].ad_bind_password` or `[auth].ad_bind_password_secret`), or a locked `[auth].ad_bind_dn`
  account, as a directory outage, which paged only once the outage lasted
  `[auth].ad_reconcile_outage_passes` passes, although the refusal recurs on every pass while it
  lasts. It now reads as a configuration refusal, like a bind refused for its DN: each such pass
  raises `ad_reconcile_aborted` with reason `directory_misconfigured` and audits
  `auth.ad_reconcile_misconfigured`. A refused service-account bind raises it under its own source,
  `directory-reconciler-service-bind`, so suspending the search refusal's
  `directory-reconciler-misconfigured` instance does not mute it; a service bind refused with
  noSuchObject, invalidDNSyntax or insufficientAccessRights moves to that source too. Neither reading strikes or revokes an account. That alert has
  no inverse, so resolve it by hand once the bind succeeds again, including after a lockout ends on
  its own. The alert's message now names `[auth].ad_bind_dn` and its password first. A corrected
  service password takes effect only after a restart.
