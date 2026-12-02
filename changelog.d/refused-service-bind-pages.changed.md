- **A service-account bind the directory refuses with invalidCredentials now pages on every
  reconcile pass.** The AD session reconciler read a wrong, locked or expired `[auth].ad_bind_dn`
  password as a directory outage, which paged only once the outage lasted
  `[auth].ad_reconcile_outage_passes` passes, although the refusal recurs until the password or the
  account is fixed. It now reads as a configuration refusal, like a bind refused for its DN: each
  such pass raises `ad_reconcile_aborted` with reason `directory_misconfigured` and audits
  `auth.ad_reconcile_misconfigured`. Neither reading strikes or revokes an account. The alert's
  message now names `[auth].ad_bind_dn` and its password first.
